//! Full Zalo PC 26.11.12 native Linux Desktop App built on CPUI (CPU-rendered, ultra-low RAM,
//! zero GPU overhead, native Wayland/X11, native IBus/Fcitx5 Vietnamese IME, native XDG File Dialogs).

use cpui::{
    App, AppControl, Appearance, Bitmap, Color, FileDialog, IconName, Side, Ui, Waker,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::{info, warn};

use zalo_core::emoji::{EMOJI_PICKER_GRID, QUICK_REACTIONS};
use zalo_core::{BenchmarkReport, ZaloEngine};
use zalo_net::QrScanResult;
use zalo_protocol::constants::msg_type;
use zalo_protocol::models::*;

use crate::doodle::DoodleState;
use crate::modals::ModalsState;
use crate::photo_viewer::PhotoViewerState;
use crate::theme::{format_full_time, format_short_time, status_dot, truncate_str, zalo_avatar, ZaloColors};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoginTab {
    Qr,
    Password,
    Enterprise,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContactsSubTab {
    Friends,
    Groups,
    Requests,
}

enum AsyncEvent {
    ServerInfoLoaded(Result<ServerConfig, String>),
    QrLoaded(Result<QrSession, String>),
    QrRenewed(QrSession),
    QrScanned { name: String, avatar: String },
    QrStatus(String),
    QrExpired,
    QrRejected(String),
    QrConfirmed(Result<LoginSession, String>),
    ProfileMeLoaded(serde_json::Value),
    LiveSyncLoaded {
        friends: Option<serde_json::Value>,
        groups: Option<serde_json::Value>,
    },
    CaptchaLoaded {
        token: String,
        png_b64: String,
    },
    PasswordLoginResult(Result<String, String>),
    BenchmarkFinished(BenchmarkReport),
    OcrFinished { path: String, text: Result<String, String> },
    NativeToolsProbed {
        sys: zalo_native::os_linux::SystemSnapshot,
        has_ocr: bool,
        has_ffmpeg: bool,
    },
}

pub struct ZaloCpuiApp {
    pub engine: ZaloEngine,
    rt: tokio::runtime::Handle,
    async_tx: mpsc::UnboundedSender<AsyncEvent>,
    async_rx: mpsc::UnboundedReceiver<AsyncEvent>,
    waker_slot: Arc<Mutex<Option<Waker>>>,
    bootstrapped_net: bool,

    // Navigation & layout
    nav_tab: NavTab,
    conv_filter: ConversationFilter,
    contacts_sub: ContactsSubTab,
    show_info_panel: bool,
    compact_mode: bool,

    // Login state
    login_tab: LoginTab,
    login_phone: String,
    login_password: String,
    login_country: String,
    login_email: String,
    login_captcha_token: String,
    login_captcha_answer: String,
    captcha_bitmap: Option<Bitmap>,
    login_status: String,
    qr_bitmap: Option<Bitmap>,
    qr_poll_generation: Arc<AtomicU64>,
    playing_voice_id: Option<String>,

    // Chat composer & toolbars
    composer_text: String,
    reply_quote: Option<QuoteRef>,
    search_query: String,
    in_chat_search_open: bool,
    in_chat_search: String,
    new_board_title: String,
    new_board_body: String,
    new_qm_shortcut: String,
    new_qm_content: String,
    ocr_tool_path: String,
    ocr_tool_output: String,
    active_sticker_cat: usize,

    // Cached CPU Bitmaps for inline photo messages
    thumb_cache: HashMap<String, Bitmap>,

    // Modals & viewers
    doodle: DoodleState,
    photo_viewer: PhotoViewerState,
    modals: ModalsState,

    // Telemetry & cached native capabilities (never spawn subprocesses on UI thread)
    sys_snapshot: zalo_native::os_linux::SystemSnapshot,
    has_ocr: bool,
    has_ffmpeg: bool,
    last_frame_instant: Instant,
    smoothed_fps: f32,
    auto_exit_ms: Option<u64>,
    launch_instant: Instant,
}

impl ZaloCpuiApp {
    pub fn new(
        engine: ZaloEngine,
        rt: tokio::runtime::Handle,
        compact_mode: bool,
        initial_tab: NavTab,
        auto_exit_ms: Option<u64>,
    ) -> Self {
        let (async_tx, async_rx) = mpsc::unbounded_channel();
        Self {
            engine,
            rt,
            async_tx,
            async_rx,
            waker_slot: Arc::new(Mutex::new(None)),
            bootstrapped_net: false,
            nav_tab: initial_tab,
            conv_filter: ConversationFilter::All,
            contacts_sub: ContactsSubTab::Friends,
            show_info_panel: !compact_mode,
            compact_mode,
            login_tab: LoginTab::Qr,
            login_phone: String::new(),
            login_password: String::new(),
            login_country: "VN".into(),
            login_email: String::new(),
            login_captcha_token: String::new(),
            login_captcha_answer: String::new(),
            captcha_bitmap: None,
            login_status: "Đang kết nối máy chủ Zalo...".into(),
            qr_bitmap: None,
            qr_poll_generation: Arc::new(AtomicU64::new(0)),
            playing_voice_id: None,
            composer_text: String::new(),
            reply_quote: None,
            search_query: String::new(),
            in_chat_search_open: false,
            in_chat_search: String::new(),
            new_board_title: String::new(),
            new_board_body: String::new(),
            new_qm_shortcut: String::new(),
            new_qm_content: String::new(),
            ocr_tool_path: String::new(),
            ocr_tool_output: String::new(),
            active_sticker_cat: 0,
            thumb_cache: HashMap::new(),
            doodle: DoodleState::default(),
            photo_viewer: PhotoViewerState::default(),
            modals: ModalsState::new(),
            sys_snapshot: zalo_native::os_linux::get_system_snapshot(),
            has_ocr: false,
            has_ffmpeg: false,
            last_frame_instant: Instant::now(),
            smoothed_fps: 60.0,
            auto_exit_ms,
            launch_instant: Instant::now(),
        }
    }

    fn bootstrap_network_once(&mut self, waker: Waker) {
        if self.bootstrapped_net {
            return;
        }
        self.bootstrapped_net = true;
        if let Ok(mut g) = self.waker_slot.lock() {
            *g = Some(waker.clone());
        }

        // Non-blocking native Linux tool probe (never spawns subprocesses on UI thread)
        let tx_probe = self.async_tx.clone();
        let w_probe = waker.clone();
        self.rt.spawn_blocking(move || {
            let sys = zalo_native::os_linux::get_system_snapshot();
            let has_ocr = zalo_native::zocr::is_tesseract_available();
            let has_ffmpeg = zalo_native::mp4thumb::has_ffmpeg();
            let _ = tx_probe.send(AsyncEvent::NativeToolsProbed {
                sys,
                has_ocr,
                has_ffmpeg,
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
        } else if self
            .engine
            .session
            .as_ref()
            .map(|s| !s.is_demo)
            .unwrap_or(false)
        {
            self.start_live_session_sync(waker);
        }
    }

    fn start_live_session_sync(&mut self, waker: Waker) {
        self.engine.start_realtime_socket(&self.rt);
        let api = self.engine.api.clone();
        let tx = self.async_tx.clone();
        self.rt.spawn(async move {
            match api.get_me().await {
                Ok(me) => {
                    let _ = tx.send(AsyncEvent::ProfileMeLoaded(me));
                    waker.wake();
                }
                Err(e) => warn!("get_me sync failed: {e}"),
            }
            let friends = match api.get_friends_list().await {
                Ok(v) => Some(v),
                Err(e) => {
                    warn!("get_friends_list sync failed: {e}");
                    None
                }
            };
            let groups = match api.get_group_list_v4().await {
                Ok(v) => Some(v),
                Err(e) => {
                    warn!("get_group_list_v4 sync failed: {e}");
                    None
                }
            };
            let _ = tx.send(AsyncEvent::LiveSyncLoaded { friends, groups });
            waker.wake();
        });
    }

    fn request_live_qr(&mut self, waker: Waker) {
        let my_gen = self.qr_poll_generation.fetch_add(1, Ordering::SeqCst) + 1;
        let gen_counter = self.qr_poll_generation.clone();
        self.qr_bitmap = None;
        self.engine.qr_session = None;
        self.login_status = "Đang tải mã QR live từ wpa.zalo.me...".into();
        let api = self.engine.api.clone();
        let lang = self.engine.settings.language;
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

            // Phase A: wait for user to scan QR (handles HTTP 408 20s heartbeats & -20 multi-layer QR renewals)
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

            // Phase B: wait for user to tap Confirm on mobile (receives zpw_sek cookie in JSON)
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
                        "Đã xác nhận trên điện thoại! Đang thiết lập phiên Zalo...".into(),
                    ));
                    waker.wake();

                    // Phase C: fetch getLoginInfo using the injected zpw_sek cookie -> gets zpw_enk + zpw_ws + service map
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

    fn drain_async_events(&mut self, ui: &mut Ui<'_>) {
        while let Ok(ev) = self.async_rx.try_recv() {
            match ev {
                AsyncEvent::ServerInfoLoaded(Ok(cfg)) => {
                    self.engine.server_config = cfg;
                    if self.engine.qr_session.is_none() {
                        self.login_status = "Đã kết nối wpa.zalo.me (Protocol v697)".into();
                    }
                }
                AsyncEvent::ServerInfoLoaded(Err(e)) => {
                    self.login_status = format!("Offline / wpa.zalo.me: {e}");
                }
                AsyncEvent::QrLoaded(Ok(qr)) => {
                    if let Ok(dec) = zalo_native::zimage::decode_base64_rgba(&qr.qr_png_base64) {
                        self.qr_bitmap = Bitmap::from_rgba(dec.width, dec.height, dec.rgba);
                    }
                    self.login_status =
                        "Mã QR live sẵn sàng! Mở Zalo trên điện thoại để quét.".into();
                    self.engine.qr_session = Some(qr);
                }
                AsyncEvent::QrLoaded(Err(e)) => {
                    self.login_status = format!("Không thể tải QR: {e}");
                }
                AsyncEvent::QrRenewed(qr) => {
                    if let Ok(dec) = zalo_native::zimage::decode_base64_rgba(&qr.qr_png_base64) {
                        self.qr_bitmap = Bitmap::from_rgba(dec.width, dec.height, dec.rgba);
                    }
                    self.login_status =
                        "Đã nhận mã QR bảo mật bước 2! Vui lòng quét lại trên điện thoại.".into();
                    self.engine.qr_session = Some(qr);
                }
                AsyncEvent::QrScanned { name, avatar } => {
                    if let Some(q) = &mut self.engine.qr_session {
                        q.scanned_user_name = Some(name.clone());
                        q.scanned_user_avatar = Some(avatar);
                    }
                    self.login_status =
                        format!("Đã quét bởi {name} — Vui lòng bấm Đăng nhập trên điện thoại!");
                    ui.toast(format!("Đã quét QR bởi {name} — hãy xác nhận trên điện thoại!"))
                        .success();
                }
                AsyncEvent::QrStatus(msg) => {
                    self.login_status = msg;
                }
                AsyncEvent::QrExpired => {
                    self.login_status =
                        "Mã QR đã hết hạn — bấm 'Tải lại mã QR' để lấy mã mới.".into();
                }
                AsyncEvent::QrRejected(msg) => {
                    if let Some(q) = &mut self.engine.qr_session {
                        q.scanned_user_name = None;
                    }
                    self.login_status = format!("Đăng nhập bị từ chối: {msg}");
                }
                AsyncEvent::QrConfirmed(Ok(sess)) => {
                    let _ = self.engine.storage.save_session(&sess);
                    self.engine.e2ee.local_uid = sess.uid.clone();
                    self.engine.session = Some(sess);
                    let _ = self.engine.hydrate_from_storage();
                    let w = ui.waker();
                    self.start_live_session_sync(w);
                    ui.toast("Đăng nhập Zalo thành công!").success();
                }
                AsyncEvent::ProfileMeLoaded(me) => {
                    self.engine.apply_profile_me(&me);
                }
                AsyncEvent::LiveSyncLoaded { friends, groups } => {
                    if let Ok((fc, gc)) = self
                        .engine
                        .ingest_live_sync_data(friends.as_ref(), groups.as_ref())
                    {
                        ui.toast(format!("Đã đồng bộ {fc} bạn bè & {gc} nhóm!")).success();
                    }
                }
                AsyncEvent::CaptchaLoaded { token, png_b64 } => {
                    self.login_captcha_token = token;
                    if let Ok(dec) = zalo_native::zimage::decode_base64_rgba(&png_b64) {
                        self.captcha_bitmap = Bitmap::from_rgba(dec.width, dec.height, dec.rgba);
                    }
                }
                AsyncEvent::QrConfirmed(Err(e)) => {
                    self.login_status = format!("Xác nhận đăng nhập thất bại: {e}");
                }
                AsyncEvent::PasswordLoginResult(Ok(msg)) => {
                    self.login_status = msg;
                }
                AsyncEvent::PasswordLoginResult(Err(e)) => {
                    self.login_status = format!("Đăng nhập lỗi: {e}");
                }
                AsyncEvent::BenchmarkFinished(rep) => {
                    self.modals.last_benchmark = Some(rep);
                    ui.toast("Hoàn tất benchmark hiệu suất CPUI Rust!").success();
                }
                AsyncEvent::OcrFinished { path, text } => match text {
                    Ok(t) => {
                        self.ocr_tool_output = t;
                        ui.toast(format!("OCR hoàn tất: {path}")).success();
                    }
                    Err(e) => {
                        self.ocr_tool_output = format!("Lỗi OCR: {e}");
                    }
                },
                AsyncEvent::NativeToolsProbed {
                    sys,
                    has_ocr,
                    has_ffmpeg,
                } => {
                    self.sys_snapshot = sys;
                    self.has_ocr = has_ocr;
                    self.has_ffmpeg = has_ffmpeg;
                }
            }
        }
    }

    fn get_or_load_thumb(&mut self, path: &str) -> Option<Bitmap> {
        if let Some(bmp) = self.thumb_cache.get(path) {
            return Some(bmp.clone());
        }
        let bytes = std::fs::read(path).ok()?;
        let dec = zalo_native::zimage::decode_bytes_rgba(&bytes).ok()?;
        let bmp = Bitmap::from_rgba(dec.width, dec.height, dec.rgba)?;
        self.thumb_cache.insert(path.to_string(), bmp.clone());
        Some(bmp)
    }

    fn trigger_send_composer(&mut self) {
        let Some(cid) = self.engine.active_conv_id.clone() else {
            return;
        };
        let text = self.composer_text.trim().to_string();
        if text.is_empty() {
            return;
        }
        let quote = self.reply_quote.take();
        if let Ok(sent) = self.engine.send_text_message(&cid, &text, quote) {
            self.composer_text.clear();
            if let Some(sess) = &self.engine.session {
                if !sess.is_demo {
                    let api = self.engine.api.clone();
                    let is_group = self
                        .engine
                        .active_conversation()
                        .map(|c| c.is_group)
                        .unwrap_or(false);
                    let content = sent.content.clone();
                    let client_id = sent.timestamp_ms;
                    self.rt.spawn(async move {
                        let _ = api.send_text(&cid, is_group, &content, client_id).await;
                    });
                }
            }
        }
    }
}

impl App for ZaloCpuiApp {
    fn update(&mut self, app: &mut AppControl<'_>) {
        if app.windows().is_empty() {
            app.quit();
            return;
        }
        if let Some(ms) = self.auto_exit_ms {
            if self.launch_instant.elapsed().as_millis() as u64 >= ms {
                app.quit();
            }
        }
    }

    fn ui(&mut self, ui: &mut Ui<'_>) {
        // Optional automated verification timer
        if let Some(ms) = self.auto_exit_ms {
            if self.launch_instant.elapsed().as_millis() as u64 >= ms {
                ui.quit();
                return;
            }
            ui.request_repaint_after(Duration::from_millis(80));
        }

        // First-frame async network bootstrap
        if !self.bootstrapped_net {
            let waker = ui.waker();
            self.bootstrap_network_once(waker);
        }

        // Frame telemetry (measure actual CPU UI pass time, not idle wait time)
        let frame_start = Instant::now();
        let dt = self.last_frame_instant.elapsed().as_secs_f32().max(0.0001);
        self.last_frame_instant = frame_start;
        self.smoothed_fps = self.smoothed_fps * 0.9 + (1.0 / dt).clamp(1.0, 240.0) * 0.1;
        self.engine.perf.fps = self.smoothed_fps;
        self.engine.perf.rss_mb = zalo_native::os_linux::get_process_rss_mb();

        // Drain async events & realtime WebSocket events
        self.drain_async_events(ui);
        let _ = self.engine.poll_realtime_events();
        if self.engine.ws_rx.is_some() {
            ui.request_repaint_after(Duration::from_millis(400));
        }

        // Handle OS drag-and-drop files directly into the active chat!
        let dropped: Vec<PathBuf> = ui.dropped_files().to_vec();
        if !dropped.is_empty() {
            if let Some(cid) = self.engine.active_conv_id.clone() {
                for p in dropped {
                    if self.engine.send_attachment_message(&cid, &p, false).is_ok() {
                        ui.toast(format!("Đã gửi tệp {}", p.display())).success();
                    }
                }
            }
        }

        // Handle native Linux XDG file dialog result for chat attachment & OCR tool
        if let Some(paths) = ui.file_dialog_result("attach_chat") {
            let list: Vec<PathBuf> = paths.to_vec();
            if let Some(cid) = self.engine.active_conv_id.clone() {
                for p in list {
                    match self.engine.send_attachment_message(&cid, &p, false) {
                        Ok(_) => {
                            ui.toast("Đã gửi tệp đính kèm!").success();
                        }
                        Err(e) => {
                            ui.toast(format!("Lỗi gửi tệp: {e}")).danger();
                        }
                    }
                }
            }
        }
        if let Some([ocr_path]) = ui.file_dialog_result("ocr_pick") {
            let p = ocr_path.to_string_lossy().to_string();
            self.ocr_tool_path = p.clone();
            let tx = self.async_tx.clone();
            let w = ui.waker();
            self.rt.spawn_blocking(move || {
                let res = zalo_native::zocr::recognize_image_file(std::path::Path::new(&p))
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
        if let Some(doodle_path) = self.doodle.show(ui, &self.engine.data_dir) {
            if let Some(cid) = self.engine.active_conv_id.clone() {
                let _ = self.engine.send_attachment_message(&cid, &doodle_path, true);
                ui.toast("Đã gửi hình vẽ Doodle!").success();
            }
        }
        self.photo_viewer.show(ui);
        self.modals.show_all(ui, &mut self.engine, &colors);

        let cpu_ms = frame_start.elapsed().as_secs_f32() * 1000.0;
        if self.engine.perf.frame_ms <= 0.01 {
            self.engine.perf.frame_ms = cpu_ms;
        } else {
            self.engine.perf.frame_ms = self.engine.perf.frame_ms * 0.7 + cpu_ms * 0.3;
        }
    }
}

impl ZaloCpuiApp {
    // =========================================================================
    // LOGIN SCREEN (LIVE QR + PASSWORD V2 + CAPTCHA + ENTERPRISE + DEMO)
    // =========================================================================
    fn render_login_screen(&mut self, ui: &mut Ui<'_>, colors: &ZaloColors) {
        let lang = self.engine.settings.language;
        ui.column()
            .fill()
            .bg(colors.chat_bg)
            .center()
            .gap(16)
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
                    .w(430)
                    .bg(colors.panel_bg)
                    .border(1, colors.border)
                    .rounded_lg()
                    .shadow_md()
                    .p(24)
                    .gap(14)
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
                                ui.column().w_fill().items_center().gap(12).children(|ui| {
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
                                                    .gap(10)
                                                    .p(12)
                                                    .children(|ui| {
                                                        ui.icon(IconName::Success)
                                                            .size(44)
                                                            .text_color(colors.online);
                                                        ui.text(scanned_name)
                                                            .text_size(16.0)
                                                            .font_bold()
                                                            .text_color(Color::hex(0x081B3A));
                                                        ui.text("Bấm 'Đăng nhập' trên điện thoại")
                                                            .text_sm()
                                                            .text_color(Color::hex(0x5A6981));
                                                        ui.spinner();
                                                    });
                                            } else if let Some(bmp) = &self.qr_bitmap {
                                                ui.image(bmp).size(204, 204);
                                            } else {
                                                ui.column().size(204, 204).center().gap(8).children(|ui| {
                                                    ui.spinner();
                                                    ui.text("Đang tải mã QR live...").text_sm().muted();
                                                });
                                            }
                                        });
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
                                    ui.row().w_fill().gap(8).children(|ui| {
                                        ui.text_input(&mut self.login_country).w(56);
                                        ui.text_input(&mut self.login_phone)
                                            .placeholder("Số điện thoại (09xxxxxxxx)")
                                            .w_fill();
                                    });
                                    ui.text_input(&mut self.login_password)
                                        .placeholder("Mật khẩu Zalo")
                                        .password()
                                        .revealable()
                                        .w_fill();
                                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                                        if let Some(cb) = &self.captcha_bitmap {
                                            ui.image(cb).size(100, 32);
                                        }
                                        ui.text_input(&mut self.login_captcha_answer)
                                            .placeholder("Mã Captcha (nếu cần)")
                                            .w_fill();
                                        if ui
                                            .button("Captcha")
                                            .icon(IconName::Refresh)
                                            .small()
                                            .outline()
                                            .clicked()
                                        {
                                            let api = self.engine.api.clone();
                                            let tx = self.async_tx.clone();
                                            let w = ui.waker();
                                            self.rt.spawn(async move {
                                                if let Ok(v) = api.get_captcha().await {
                                                    let token = v["data"]["token"].as_str().unwrap_or_default().to_string();
                                                    let img = v["data"]["image"].as_str().unwrap_or_default().to_string();
                                                    if !img.is_empty() {
                                                        let _ = tx.send(AsyncEvent::CaptchaLoaded { token, png_b64: img });
                                                        w.wake();
                                                    }
                                                }
                                            });
                                        }
                                    });
                                    if ui
                                        .button("Đăng nhập mật khẩu (AES-256-CBC)")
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
                                        self.login_status = "Đang mã hóa PasswordCipher & xác thực...".into();
                                        self.rt.spawn(async move {
                                            match api.login_password_v2(&phone, &pass, &ctok, &cans, &country, lang).await {
                                                Ok(v) if v["error_code"].as_i64() == Some(0) => {
                                                    let login = api.get_login_info(lang, None).await.map_err(|e| e.to_string());
                                                    let _ = tx.send(AsyncEvent::QrConfirmed(login));
                                                }
                                                Ok(v) => {
                                                    let _ = tx.send(AsyncEvent::PasswordLoginResult(Ok(format!(
                                                        "Phản hồi Zalo ({}): {}",
                                                        v["error_code"], v["error_message"]
                                                    ))));
                                                }
                                                Err(e) => {
                                                    let _ = tx.send(AsyncEvent::PasswordLoginResult(Err(e.to_string())));
                                                }
                                            }
                                            w.wake();
                                        });
                                    }
                                });
                            }
                            LoginTab::Enterprise => {
                                ui.column().w_fill().gap(10).children(|ui| {
                                    ui.text_input(&mut self.login_email)
                                        .placeholder("name@company.com")
                                        .w_fill();
                                    ui.text_input(&mut self.login_password)
                                        .placeholder("Mật khẩu Enterprise")
                                        .password()
                                        .revealable()
                                        .w_fill();
                                    ui.text("Hỗ trợ /api/enterprise/loginEmailPassword (QoS 11177)")
                                        .text_sm()
                                        .muted();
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
                            let _ = self.engine.enter_demo_workspace();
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
                ui.column().fill().bg(colors.panel_bg).children(|ui| match self.nav_tab {
                    NavTab::Contacts => self.render_contacts_view(ui, colors),
                    NavTab::Todo => self.render_todo_view(ui, colors),
                    NavTab::Tools => self.render_tools_and_perf_view(ui, colors),
                    _ => {}
                });
            }
        });
    }

    fn render_left_rail(&mut self, ui: &mut Ui<'_>, colors: &ZaloColors) {
        let total_unread = self.engine.total_unread();
        let req_count = self.engine.friend_requests.len() as u32;
        let todo_open = self.engine.todos.iter().filter(|t| !t.done).count() as u32;
        let my_name = self
            .engine
            .session
            .as_ref()
            .map(|s| s.profile.display_name.clone())
            .unwrap_or_else(|| "Z".into());
        let my_uid = self
            .engine
            .session
            .as_ref()
            .map(|s| s.uid.clone())
            .unwrap_or_default();

        ui.column()
            .w(64)
            .h_fill()
            .bg(colors.rail_bg)
            .py(14)
            .gap(8)
            .items_center()
            .children(|ui| {
                zalo_avatar(ui, &my_uid, &my_name, 42.0, true, false, colors);
                ui.column().h(8);

                let nav_items = [
                    (NavTab::Chats, IconName::MessageCircle, "Tin nhắn", total_unread),
                    (NavTab::Contacts, IconName::Users, "Danh bạ", req_count),
                    (NavTab::Todo, IconName::SquareCheck, "Zalo To-Do", todo_open),
                    (NavTab::Cloud, IconName::Cloud, "Cloud của tôi", 0),
                    (NavTab::Tools, IconName::Zap, "Hiệu suất & Native Tools", 0),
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
                        self.nav_tab = tab;
                        if tab == NavTab::Cloud {
                            let _ = self.engine.select_conversation("cloud_of_me");
                        }
                    }
                }

                ui.spacer();

                // Language pill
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
                ui.tooltip(&lang_resp, "Đổi Tiếng Việt / English");
                if lang_resp.clicked() {
                    self.engine.settings.language = match self.engine.settings.language {
                        Language::Vietnamese => Language::English,
                        Language::English => Language::Vietnamese,
                    };
                    let _ = self.engine.save_settings();
                }

                // Theme toggle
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
                ui.tooltip(&th_resp, "Chế độ Sáng / Tối");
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

                // Settings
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
                ui.tooltip(&set_resp, "Cài đặt");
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
                ui.tooltip(&out_resp, "Đăng xuất");
                if out_resp.clicked() {
                    let _ = self.engine.logout();
                    let w = ui.waker();
                    self.request_live_qr(w);
                }
            });
    }

    fn render_conversation_sidebar(&mut self, ui: &mut Ui<'_>, colors: &ZaloColors) {
        let lang = self.engine.settings.language;
        let width = if self.compact_mode { 250.0 } else { 300.0 };

        let mut select_req: Option<String> = None;
        let mut pin_req: Option<String> = None;
        let mut mute_req: Option<String> = None;
        let mut e2ee_req: Option<String> = None;

        ui.column()
            .w(width)
            .h_fill()
            .bg(colors.sidebar_bg)
            .border(1, colors.border)
            .p(10)
            .gap(8)
            .children(|ui| {
                // Search row + create group
                ui.row().w_fill().gap(6).items_center().children(|ui| {
                    let changed = ui
                        .text_input(&mut self.search_query)
                        .placeholder("Tìm kiếm (FTS5 tiếng Việt)...")
                        .icon(IconName::Search)
                        .small()
                        .w_fill()
                        .changed();
                    if changed {
                        self.engine.global_search(&self.search_query.clone());
                    }
                    if ui
                        .button("Tạo nhóm")
                        .icon(IconName::UserPlus)
                        .icon_only()
                        .small()
                        .outline()
                        .tooltip("Tạo nhóm chat mới")
                        .clicked()
                    {
                        ui.open_dialog("create_group");
                    }
                });

                // Instant Vietnamese FTS5 Search results panel
                if !self.search_query.trim().is_empty() {
                    let hits = self.engine.search_results.clone();
                    ui.text(format_args!(
                        "Kết quả ({} — {:.0} µs FTS5):",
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
                                        SearchResultKind::Group => IconName::Users,
                                        SearchResultKind::Friend => IconName::User,
                                        _ => IconName::Search,
                                    };
                                    if ui
                                        .button(format!(
                                            "{} — {}",
                                            h.title,
                                            truncate_str(&h.snippet, 26)
                                        ))
                                        .icon(ico)
                                        .ghost()
                                        .small()
                                        .w_fill()
                                        .clicked()
                                    {
                                        select_req = Some(h.conv_id.clone());
                                        self.search_query.clear();
                                        self.engine.search_results.clear();
                                    }
                                });
                            }
                        });
                    });
                    ui.separator();
                }

                // Filter pills (All / Unread / Groups)
                ui.row().w_fill().gap(4).flex_wrap().children(|ui| {
                    let filters = [
                        (ConversationFilter::All, self.engine.i18n.t(lang, "FILTER_ALL")),
                        (ConversationFilter::Unread, self.engine.i18n.t(lang, "FILTER_UNREAD")),
                        (ConversationFilter::Groups, self.engine.i18n.t(lang, "FILTER_GROUPS")),
                    ];
                    for (f, label) in filters {
                        let active = self.conv_filter == f;
                        let btn = ui.button(label).small();
                        let clicked = if active {
                            btn.primary().clicked()
                        } else {
                            btn.ghost().clicked()
                        };
                        if clicked {
                            self.conv_filter = f;
                        }
                    }
                    for lbl in &self.engine.labels.clone() {
                        let c = Color::hex(
                            ((lbl.color_rgb[0] as u32) << 16)
                                | ((lbl.color_rgb[1] as u32) << 8)
                                | (lbl.color_rgb[2] as u32),
                        );
                        let active = self.conv_filter == ConversationFilter::Label(lbl.id);
                        let (_, r) = ui
                            .row()
                            .px(7)
                            .py(3)
                            .gap(4)
                            .rounded_full()
                            .items_center()
                            .bg(if active { c } else { colors.surface })
                            .children_with_response(|ui| {
                                if !active {
                                    status_dot(ui, c, 7.0);
                                }
                                ui.text(&lbl.name).text_size(11.5).text_color(if active {
                                    Color::hex(0xFFFFFF)
                                } else {
                                    colors.text_primary
                                });
                            });
                        if r.clicked() {
                            self.conv_filter = ConversationFilter::Label(lbl.id);
                        }
                    }
                });

                ui.separator();

                // Conversation list
                let convs = self.engine.conversations.clone();
                let active_id = self.engine.active_conv_id.clone();

                ui.scroll().fill().children(|ui| {
                    ui.column().w_fill().gap(3).children(|ui| {
                        for c in convs {
                            let visible = match self.conv_filter {
                                ConversationFilter::All => !c.archived,
                                ConversationFilter::Unread => c.unread_count > 0,
                                ConversationFilter::Groups => c.is_group,
                                ConversationFilter::Label(lid) => c.label_id == Some(lid),
                            };
                            if !visible {
                                continue;
                            }
                            let selected = active_id.as_deref() == Some(c.id.as_str());
                            let row_bg = if selected {
                                colors.bubble_out
                            } else {
                                Color::hex(0x000000).alpha(0.0)
                            };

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
                                        zalo_avatar(
                                            ui,
                                            &c.id,
                                            &c.title,
                                            40.0,
                                            c.is_online,
                                            c.is_cloud,
                                            colors,
                                        );
                                        ui.column().w_fill().gap(3).children(|ui| {
                                            ui.row().w_fill().gap(4).items_center().children(|ui| {
                                                if c.pinned {
                                                    ui.icon(IconName::Pin)
                                                        .size(12)
                                                        .text_color(colors.primary);
                                                }
                                                if c.e2ee_enabled {
                                                    ui.icon(IconName::Lock)
                                                        .size(12)
                                                        .text_color(colors.e2ee);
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
                                                    "Đang soạn tin...".to_string()
                                                } else {
                                                    c.last_message_preview.clone()
                                                };
                                                if c.unread_count == 0 {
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
                                    select_req = Some(c.id.clone());
                                }
                                ui.context_menu(&resp).children(|ui| {
                                    if ui
                                        .menu_item(if c.pinned { "Bỏ ghim hội thoại" } else { "Ghim hội thoại" })
                                        .icon(IconName::Pin)
                                        .clicked()
                                    {
                                        pin_req = Some(c.id.clone());
                                    }
                                    if ui
                                        .menu_item(if c.muted { "Bật thông báo" } else { "Tắt thông báo" })
                                        .icon(if c.muted { IconName::Bell } else { IconName::BellOff })
                                        .clicked()
                                    {
                                        mute_req = Some(c.id.clone());
                                    }
                                    if ui
                                        .menu_item(if c.e2ee_enabled { "Tắt Signal E2EE" } else { "Bật Signal E2EE" })
                                        .icon(IconName::Lock)
                                        .clicked()
                                    {
                                        e2ee_req = Some(c.id.clone());
                                    }
                                });
                            });
                        }
                    });
                });
            });

        if let Some(id) = select_req {
            let _ = self.engine.select_conversation(&id);
        }
        if let Some(id) = pin_req {
            self.engine.toggle_conv_pin(&id);
        }
        if let Some(id) = mute_req {
            self.engine.toggle_conv_mute(&id);
        }
        if let Some(id) = e2ee_req {
            self.engine.toggle_conv_e2ee(&id);
        }
    }

    fn render_chat_area(&mut self, ui: &mut Ui<'_>, colors: &ZaloColors) {
        let Some(conv) = self.engine.active_conversation().cloned() else {
            ui.column().fill().center().gap(8).children(|ui| {
                ui.heading("Chào mừng đến với Zalo Rust CPUI trên Linux");
                ui.text("Chọn một hội thoại bên trái để bắt đầu nhắn tin tốc độ cao.")
                    .muted();
            });
            return;
        };

        let lang = self.engine.settings.language;
        let mut react_action: Option<(String, String)> = None;
        let mut vote_action: Option<(String, String)> = None;
        let mut recall_action: Option<String> = None;
        let mut star_action: Option<String> = None;
        let mut pin_action: Option<String> = None;
        let mut open_photo: Option<(PathBuf, String)> = None;

        ui.column().fill().bg(colors.chat_bg).children(|ui| {
            // 1. Chat Header Bar
            ui.column()
                .w_fill()
                .bg(colors.panel_bg)
                .border(1, colors.border)
                .px(14)
                .py(10)
                .gap(6)
                .children(|ui| {
                    ui.row().w_fill().gap(10).items_center().children(|ui| {
                        zalo_avatar(
                            ui,
                            &conv.id,
                            &conv.title,
                            38.0,
                            conv.is_online,
                            conv.is_cloud,
                            colors,
                        );
                        ui.column().w_fill().gap(2).children(|ui| {
                            ui.row().gap(8).items_center().children(|ui| {
                                ui.text(&conv.title).text_size(15.5).font_semibold().truncate();
                                if conv.e2ee_enabled {
                                    let b = ui
                                        .button("Signal E2EE")
                                        .icon(IconName::ShieldCheck)
                                        .small()
                                        .outline()
                                        .tooltip("Xác minh mã an toàn 60 chữ số");
                                    if b.clicked() {
                                        self.modals.e2ee_modal_conv = Some(conv.id.clone());
                                        ui.open_dialog("e2ee_verify");
                                    }
                                }
                            });
                            let subtitle = if conv.is_cloud {
                                "Lưu trữ tệp, ảnh & ghi chú cá nhân tức thì".to_string()
                            } else if conv.is_group {
                                let n = self
                                    .engine
                                    .groups
                                    .iter()
                                    .find(|g| g.group_id == conv.id)
                                    .map(|g| g.member_count)
                                    .unwrap_or(2);
                                format!("{n} {}", self.engine.i18n.t(lang, "MEMBERS"))
                            } else if conv.is_online {
                                self.engine.i18n.t(lang, "ONLINE").to_string()
                            } else {
                                self.engine.i18n.t(lang, "OFFLINE").to_string()
                            };
                            ui.text(subtitle).text_sm().muted();
                        });

                        if !conv.is_cloud {
                            if ui
                                .button("Gọi thoại")
                                .icon(IconName::Phone)
                                .icon_only()
                                .ghost()
                                .tooltip("Gọi thoại VoIP")
                                .clicked()
                            {
                                let kind = if conv.is_group { CallKind::GroupAudio } else { CallKind::Audio };
                                self.engine.call_engine.start_outgoing(&conv.id, &conv.title, kind, vec![conv.id.clone()]);
                            }
                            if ui
                                .button("Gọi video")
                                .icon(IconName::Video)
                                .icon_only()
                                .ghost()
                                .tooltip("Gọi Video")
                                .clicked()
                            {
                                let kind = if conv.is_group { CallKind::GroupVideo } else { CallKind::Video };
                                self.engine.call_engine.start_outgoing(&conv.id, &conv.title, kind, vec![conv.id.clone()]);
                            }
                        }
                        if ui
                            .button("Tìm trong chat")
                            .icon(IconName::Search)
                            .icon_only()
                            .ghost()
                            .tooltip("Tìm trong hội thoại")
                            .clicked()
                        {
                            self.in_chat_search_open = !self.in_chat_search_open;
                        }
                        if !self.compact_mode
                            && ui
                                .button("Thông tin")
                                .icon(IconName::PanelRight)
                                .icon_only()
                                .ghost()
                                .tooltip("Bật/tắt bảng thông tin hội thoại")
                                .clicked()
                        {
                            self.show_info_panel = !self.show_info_panel;
                        }
                    });

                    if self.in_chat_search_open {
                        ui.row().w_fill().gap(8).items_center().children(|ui| {
                            ui.text_input(&mut self.in_chat_search)
                                .placeholder("Lọc tin nhắn trong đoạn chat này...")
                                .icon(IconName::Search)
                                .small()
                                .w_fill();
                            if ui.button("Đóng").icon(IconName::Close).icon_only().small().ghost().clicked() {
                                self.in_chat_search.clear();
                                self.in_chat_search_open = false;
                            }
                        });
                    }
                });

            // 2. Pinned Message Banner
            if let Some(pin_id) = &conv.pinned_msg_id {
                if let Some(pinned) = self
                    .engine
                    .active_messages()
                    .iter()
                    .find(|m| &m.msg_id == pin_id)
                    .cloned()
                {
                    ui.row()
                        .w_fill()
                        .bg(colors.surface)
                        .border(1, colors.border)
                        .px(14)
                        .py(6)
                        .gap(8)
                        .items_center()
                        .children(|ui| {
                            ui.icon(IconName::Pin).size(14).text_color(colors.primary);
                            ui.text("Ghim:").font_semibold().text_sm().text_color(colors.primary);
                            ui.text(&pinned.content).text_sm().truncate().w_fill();
                            if ui.button("Bỏ ghim").small().ghost().clicked() {
                                self.engine.toggle_pin_message(&conv.id, &pinned.msg_id);
                            }
                        });
                }
            }

            // 3. Scrollable Message Timeline (`stick_to_end()`)
            let msgs = self.engine.active_messages().to_vec();
            let filter_folded = zalo_storage::fold_vietnamese(&self.in_chat_search);

            ui.scroll()
                .fill()
                .stick_to_end()
                .p(14)
                .children(|ui| {
                    ui.column().w_fill().gap(10).children(|ui| {
                        for m in &msgs {
                            if !filter_folded.is_empty()
                                && !zalo_storage::fold_vietnamese(&m.content).contains(&filter_folded)
                            {
                                continue;
                            }

                            ui.key(&m.msg_id, |ui| {
                                let row = ui.row().w_fill().gap(8).items_start();
                                let row = if m.is_outgoing {
                                    row.justify_end()
                                } else {
                                    row.justify_start()
                                };
                                row.children(|ui| {
                                    if !m.is_outgoing {
                                        zalo_avatar(
                                            ui,
                                            &m.from_uid,
                                            &m.sender_name,
                                            30.0,
                                            false,
                                            false,
                                            colors,
                                        );
                                    }

                                    let bubble_bg = if m.is_outgoing {
                                        colors.bubble_out
                                    } else {
                                        colors.bubble_in
                                    };

                                    ui.column()
                                        .max_w(440)
                                        .bg(bubble_bg)
                                        .border(1, colors.border)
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

                                            // Quoted reply block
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

                                            // Message Body by type
                                            if m.is_recalled {
                                                ui.text(self.engine.i18n.t(lang, "RECALLED_MSG"))
                                                    .italic()
                                                    .muted();
                                            } else if m.msg_type == msg_type::STICKER {
                                                ui.text(&m.content).text_size(22.0).font_semibold();
                                            } else if m.msg_type == msg_type::VOICE {
                                                let playing = self.playing_voice_id.as_deref() == Some(m.msg_id.as_str());
                                                let dur = m.attachment.as_ref().and_then(|a| a.duration_secs).unwrap_or(10);
                                                ui.row().gap(8).items_center().children(|ui| {
                                                    if ui
                                                        .button("Play")
                                                        .icon(if playing { IconName::Pause } else { IconName::Play })
                                                        .icon_only()
                                                        .primary()
                                                        .small()
                                                        .clicked()
                                                    {
                                                        self.playing_voice_id = if playing { None } else { Some(m.msg_id.clone()) };
                                                    }
                                                    ui.progress(if playing { 0.62 } else { 0.0 }).w(140);
                                                    ui.text(format_args!("0:{dur:02} Opus")).text_sm().muted();
                                                });
                                            } else if m.msg_type == msg_type::LINK_CLIENT {
                                                let card_bg = if m.is_outgoing {
                                                    colors.bubble_out_card
                                                } else {
                                                    colors.surface
                                                };
                                                ui.column()
                                                    .w_fill()
                                                    .bg(card_bg)
                                                    .border(1, colors.border)
                                                    .rounded_md()
                                                    .p(8)
                                                    .gap(4)
                                                    .children(|ui| {
                                                        ui.row().gap(4).items_center().children(|ui| {
                                                            ui.icon(IconName::Link).size(13).text_color(colors.link_text);
                                                            ui.text("Liên kết xem trước").text_size(12.0).font_semibold().text_color(colors.link_text);
                                                        });
                                                        let (_, link_resp) = ui
                                                            .row()
                                                            .w_fill()
                                                            .children_with_response(|ui| {
                                                                ui.text(&m.content)
                                                                    .text_sm()
                                                                    .text_color(colors.link_text);
                                                            });
                                                        if link_resp.clicked() {
                                                            if let Some(url) = m.content.split_whitespace().next() {
                                                                let _ = zalo_native::zfile::open_with_system(url);
                                                            }
                                                        }
                                                    });
                                            } else if let Some(poll) = &m.poll {
                                                ui.row().gap(6).items_center().children(|ui| {
                                                    ui.icon(IconName::ListOrdered).size(16).text_color(colors.primary);
                                                    ui.text(&poll.question).font_semibold();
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
                                                        if ui
                                                            .button(format!(
                                                                "{} ({} phiếu — {:.0}%)",
                                                                opt.text,
                                                                opt.voter_ids.len(),
                                                                ratio * 100.0
                                                            ))
                                                            .outline()
                                                            .small()
                                                            .w_fill()
                                                            .clicked()
                                                        {
                                                            vote_action = Some((m.msg_id.clone(), opt.id.clone()));
                                                        }
                                                        ui.progress(ratio).w_fill();
                                                    });
                                                }
                                            } else {
                                                if !m.content.is_empty() {
                                                    ui.text(&m.content);
                                                }
                                                if let Some(att) = &m.attachment {
                                                    if m.msg_type == msg_type::PHOTO || m.msg_type == msg_type::DOODLE {
                                                        if let Some(lp) = &att.local_path {
                                                            if let Some(bmp) = self.get_or_load_thumb(lp) {
                                                                let (bw, bh) = bmp.size();
                                                                let scale = (300.0 / (bw.max(1) as f32)).min(1.0);
                                                                let (_, img_resp) = ui
                                                                    .row()
                                                                    .rounded_md()
                                                                    .overflow_hidden()
                                                                    .children_with_response(|ui| {
                                                                        ui.image(&bmp).size(
                                                                            bw as f32 * scale,
                                                                            bh as f32 * scale,
                                                                        );
                                                                    });
                                                                ui.tooltip(&img_resp, "Bấm để xem ảnh lớn & trích xuất chữ OCR");
                                                                if img_resp.clicked() {
                                                                    open_photo = Some((PathBuf::from(lp), att.name.clone()));
                                                                }
                                                            }
                                                        }
                                                    } else {
                                                        ui.row()
                                                            .w_fill()
                                                            .bg(colors.surface)
                                                            .border(1, colors.border)
                                                            .rounded_md()
                                                            .p(8)
                                                            .gap(8)
                                                            .items_center()
                                                            .children(|ui| {
                                                                ui.icon(IconName::FileText).size(20).text_color(colors.primary);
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
                                                            });
                                                    }
                                                }
                                            }

                                            // Message Footer (timestamp, status, E2EE, reactions, actions dropdown)
                                            let footer_muted = if m.is_outgoing {
                                                colors.bubble_out_muted
                                            } else {
                                                colors.text_secondary
                                            };
                                            ui.row().w_fill().gap(6).items_center().flex_wrap().children(|ui| {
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
                                                    let st_lbl = match m.status {
                                                        msg_type::STATUS_SEEN => "Đã xem",
                                                        msg_type::STATUS_DELIVERED => "Đã nhận",
                                                        _ => "Đã gửi",
                                                    };
                                                    ui.text(st_lbl).text_size(10.5).text_color(footer_muted);
                                                }

                                                for (ri, r) in m.reactions.iter().enumerate() {
                                                    ui.key(ri, |ui| {
                                                        if ui
                                                            .button(format!("{} {}", r.icon, r.count))
                                                            .small()
                                                            .outline()
                                                            .clicked()
                                                        {
                                                            react_action = Some((m.msg_id.clone(), r.icon.clone()));
                                                        }
                                                    });
                                                }

                                                ui.spacer();
                                                if !m.is_recalled {
                                                    let (_, more) = ui
                                                        .row()
                                                        .px(5)
                                                        .py(2)
                                                        .rounded(6)
                                                        .items_center()
                                                        .hover(|s| s.bg(colors.surface))
                                                        .children_with_response(|ui| {
                                                            ui.icon(IconName::More)
                                                                .size(15)
                                                                .text_color(footer_muted);
                                                        });
                                                    ui.dropdown_menu(&more).children(|ui| {
                                                        for emo in QUICK_REACTIONS {
                                                            if ui.menu_item(format!("Thả cảm xúc {emo}")).clicked() {
                                                                react_action = Some((m.msg_id.clone(), (*emo).to_string()));
                                                            }
                                                        }
                                                        ui.menu_separator();
                                                        if ui.menu_item("Trả lời").icon(IconName::Quote).clicked() {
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
                                                        if ui.menu_item("Chuyển tiếp").icon(IconName::Share).clicked() {
                                                            self.modals.forward_msg_content = Some(m.content.clone());
                                                            ui.open_dialog("forward_msg");
                                                        }
                                                        if ui.menu_item("Sao chép").icon(IconName::Copy).clicked() {
                                                            ui.copy_text(&m.content);
                                                            ui.toast("Đã sao chép tin nhắn").success();
                                                        }
                                                        if ui.menu_item("Đánh dấu sao").icon(IconName::Star).clicked() {
                                                            star_action = Some(m.msg_id.clone());
                                                        }
                                                        if ui.menu_item("Ghim tin nhắn").icon(IconName::Pin).clicked() {
                                                            pin_action = Some(m.msg_id.clone());
                                                        }
                                                        if m.is_outgoing
                                                            && ui
                                                                .menu_item("Thu hồi tin nhắn")
                                                                .icon(IconName::Undo)
                                                                .danger()
                                                                .clicked()
                                                        {
                                                            recall_action = Some(m.msg_id.clone());
                                                        }
                                                    });
                                                }
                                            });
                                        });
                                });
                            });
                        }
                    });
                });

            // 4. Composer Bar with native Popovers (Emoji, Sticker, Quick Messages) + Native Linux File Picker
            ui.column()
                .w_fill()
                .bg(colors.panel_bg)
                .border(1, colors.border)
                .px(12)
                .py(8)
                .gap(6)
                .children(|ui| {
                    if let Some(q) = self.reply_quote.clone() {
                        ui.row().w_fill().gap(8).items_center().bg(colors.surface).px(8).py(4).rounded_sm().children(|ui| {
                            ui.icon(IconName::Quote).size(13).text_color(colors.primary);
                            ui.text(format_args!(
                                "Trả lời {}: {}",
                                q.sender_name,
                                truncate_str(&q.preview, 54)
                            ))
                            .text_sm()
                            .w_fill()
                            .truncate();
                            if ui.button("Hủy").icon(IconName::Close).icon_only().small().ghost().clicked() {
                                self.reply_quote = None;
                            }
                        });
                    }

                    // Toolbar row
                    ui.row().w_fill().gap(4).items_center().flex_wrap().children(|ui| {
                        // Emoji popover
                        let emo_btn = ui
                            .button("Emoji")
                            .icon(IconName::Smile)
                            .icon_only()
                            .small()
                            .ghost()
                            .tooltip("Biểu cảm Emoji")
                            .response();
                        ui.popover(&emo_btn).side(Side::Top).children(|ui| {
                            ui.flow().w(280).gap(4).children(|ui| {
                                for emo in EMOJI_PICKER_GRID.iter().take(32) {
                                    if ui.button(*emo).small().ghost().clicked() {
                                        self.composer_text.push_str(emo);
                                    }
                                }
                            });
                        });

                        // Sticker popover
                        let stk_btn = ui
                            .button("Sticker")
                            .icon(IconName::Sparkle)
                            .icon_only()
                            .small()
                            .ghost()
                            .tooltip("Sticker Zalo")
                            .response();
                        ui.popover(&stk_btn).side(Side::Top).children(|ui| {
                            let cats = self.engine.sticker_categories.clone();
                            ui.column().w(300).gap(6).children(|ui| {
                                ui.row().gap(4).children(|ui| {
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
                                if let Some(cat) = cats.get(self.active_sticker_cat) {
                                    ui.flow().w_fill().gap(4).children(|ui| {
                                        for st in &cat.stickers {
                                            if ui
                                                .button(format!("{} {}", st.emoji_fallback, st.label))
                                                .small()
                                                .outline()
                                                .clicked()
                                            {
                                                let _ = self.engine.send_sticker_message(&conv.id, st);
                                                ui.close_popover();
                                            }
                                        }
                                    });
                                }
                            });
                        });

                        // Native Linux XDG Portal File Dialog!
                        if ui
                            .button("Gửi tệp")
                            .icon(IconName::Paperclip)
                            .icon_only()
                            .small()
                            .ghost()
                            .tooltip("Đính kèm tệp / ảnh (XDG File Dialog)")
                            .clicked()
                        {
                            ui.show_file_dialog(
                                "attach_chat",
                                FileDialog::open_files().title("Chọn tệp hoặc ảnh gửi Zalo"),
                            );
                        }

                        // Screenshot
                        if ui
                            .button("Chụp ảnh màn hình")
                            .icon(IconName::Camera)
                            .icon_only()
                            .small()
                            .ghost()
                            .tooltip("Chụp ảnh màn hình Linux")
                            .clicked()
                        {
                            let shot = self
                                .engine
                                .data_dir
                                .join("media")
                                .join(format!("shot_{}.png", chrono::Utc::now().timestamp_millis()));
                            if let Some(par) = shot.parent() {
                                let _ = std::fs::create_dir_all(par);
                            }
                            match zalo_native::zimage::capture_screenshot(&shot) {
                                Ok(()) => {
                                    let _ = self.engine.send_attachment_message(&conv.id, &shot, false);
                                    ui.toast("Đã chụp & gửi ảnh màn hình!").success();
                                }
                                Err(e) => {
                                    ui.toast(format!("Chụp màn hình: {e}")).warning();
                                }
                            }
                        }

                        // Doodle
                        if ui
                            .button("Doodle")
                            .icon(IconName::PenTool)
                            .icon_only()
                            .small()
                            .ghost()
                            .tooltip("Vẽ Doodle")
                            .clicked()
                        {
                            ui.open_dialog("doodle");
                        }

                        // Poll
                        if ui
                            .button("Bình chọn")
                            .icon(IconName::ListOrdered)
                            .icon_only()
                            .small()
                            .ghost()
                            .tooltip("Tạo bình chọn")
                            .clicked()
                        {
                            ui.open_dialog("create_poll");
                        }

                        // To-Do
                        if ui
                            .button("To-Do")
                            .icon(IconName::SquareCheck)
                            .icon_only()
                            .small()
                            .ghost()
                            .tooltip("Giao việc Zalo To-Do")
                            .clicked()
                        {
                            ui.open_dialog("create_todo");
                        }

                        // Quick Messages popover
                        let qm_btn = ui
                            .button("Tin nhắn nhanh")
                            .icon(IconName::Zap)
                            .icon_only()
                            .small()
                            .ghost()
                            .tooltip("Tin nhắn nhanh (/shortcut)")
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

                        ui.spacer();

                        // E2EE toggle button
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

                    // Input + Send button row (fills cleanly with ZERO clipping!)
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        let hint = format!("{}{}", self.engine.i18n.t(lang, "COMPOSER_HINT"), conv.title);
                        let submitted = ui
                            .text_input(&mut self.composer_text)
                            .placeholder(hint)
                            .w_fill()
                            .submitted();
                        let clicked = ui
                            .button(self.engine.i18n.t(lang, "SEND"))
                            .icon(IconName::Send)
                            .primary()
                            .clicked();
                        if (submitted && self.engine.settings.enter_to_send) || clicked {
                            self.trigger_send_composer();
                        }
                    });
                });
        });

        // Apply deferred message actions
        if let Some((mid, icon)) = react_action {
            self.engine.toggle_reaction(&conv.id, &mid, &icon);
        }
        if let Some((mid, oid)) = vote_action {
            self.engine.vote_poll(&conv.id, &mid, &oid);
        }
        if let Some(mid) = recall_action {
            self.engine.recall_message(&conv.id, &mid);
        }
        if let Some(mid) = star_action {
            self.engine.toggle_star_message(&conv.id, &mid);
        }
        if let Some(mid) = pin_action {
            self.engine.toggle_pin_message(&conv.id, &mid);
        }
        if let Some((p, title)) = open_photo {
            self.photo_viewer.open_file(ui, &p, title);
        }
    }

    fn render_right_info_panel(&mut self, ui: &mut Ui<'_>, colors: &ZaloColors) {
        let Some(conv) = self.engine.active_conversation().cloned() else {
            return;
        };
        let lang = self.engine.settings.language;
        let mut open_photo: Option<(PathBuf, String)> = None;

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
                    zalo_avatar(ui, &conv.id, &conv.title, 54.0, conv.is_online, conv.is_cloud, colors);
                    ui.text(&conv.title).text_size(15.0).font_semibold();
                    ui.row().gap(6).children(|ui| {
                        if ui
                            .button(if conv.muted { "Bật TB" } else { "Tắt TB" })
                            .icon(if conv.muted { IconName::Bell } else { IconName::BellOff })
                            .small()
                            .outline()
                            .clicked()
                        {
                            self.engine.toggle_conv_mute(&conv.id);
                        }
                        if ui
                            .button(if conv.pinned { "Bỏ ghim" } else { "Ghim" })
                            .icon(IconName::Pin)
                            .small()
                            .outline()
                            .clicked()
                        {
                            self.engine.toggle_conv_pin(&conv.id);
                        }
                    });
                });

                ui.separator();

                ui.scroll().fill().children(|ui| {
                    ui.column().w_fill().gap(10).children(|ui| {
                        // Signal E2EE Status Card
                        if conv.e2ee_enabled {
                            ui.card().w_fill().p(10).gap(6).children(|ui| {
                                ui.row().gap(6).items_center().children(|ui| {
                                    ui.icon(IconName::ShieldCheck).size(15).text_color(colors.e2ee);
                                    ui.text("Mã hóa đầu cuối Signal").font_semibold().text_sm().text_color(colors.e2ee);
                                });
                                if ui.button("Xem mã an toàn 60 số").small().outline().w_fill().clicked() {
                                    self.modals.e2ee_modal_conv = Some(conv.id.clone());
                                    ui.open_dialog("e2ee_verify");
                                }
                            });
                        }

                        // Labels
                        ui.column().w_fill().gap(4).children(|ui| {
                            ui.row().w_fill().justify_between().items_center().children(|ui| {
                                ui.text("Thẻ phân loại").font_semibold().text_sm();
                                if conv.label_id.is_some() && ui.button("Xóa").small().ghost().clicked() {
                                    self.engine.set_conv_label(&conv.id, None);
                                }
                            });
                            ui.flow().w_fill().gap(4).children(|ui| {
                                for l in &self.engine.labels.clone() {
                                    let c = Color::hex(
                                        ((l.color_rgb[0] as u32) << 16)
                                            | ((l.color_rgb[1] as u32) << 8)
                                            | (l.color_rgb[2] as u32),
                                    );
                                    let active = conv.label_id == Some(l.id);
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
                                        self.engine.set_conv_label(&conv.id, Some(l.id));
                                    }
                                }
                            });
                        });

                        ui.separator();

                        // Group Members
                        if conv.is_group {
                            if let Some(g) = self.engine.groups.iter().find(|g| g.group_id == conv.id).cloned() {
                                ui.text(format_args!("Thành viên nhóm ({})", g.member_count))
                                    .font_semibold()
                                    .text_sm();
                                for mem in &g.members {
                                    ui.row().w_fill().gap(6).items_center().children(|ui| {
                                        status_dot(
                                            ui,
                                            if mem.is_online { colors.online } else { colors.text_secondary },
                                            8.0,
                                        );
                                        ui.text(&mem.display_name).text_sm().truncate().w_fill();
                                        if mem.is_creator {
                                            ui.text("Trưởng nhóm").text_size(11.0).text_color(colors.star);
                                        } else if mem.is_admin {
                                            ui.text("Phó nhóm").text_size(11.0).text_color(colors.primary);
                                        }
                                    });
                                }
                                if let Some(link) = &g.invite_link {
                                    if ui.button(link).icon(IconName::Link).small().outline().w_fill().clicked() {
                                        ui.copy_text(link);
                                        ui.toast("Đã sao chép link tham gia nhóm!").success();
                                    }
                                }
                                ui.separator();
                            }
                        }

                        // Group Board (Notes & Reminders)
                        ui.text(self.engine.i18n.t(lang, "BOARD_SECTION")).font_semibold().text_sm();
                        for topic in self
                            .engine
                            .board_topics
                            .iter()
                            .filter(|t| t.conv_id == conv.id)
                        {
                            ui.card().w_fill().p(8).gap(3).children(|ui| {
                                ui.row().gap(5).items_center().children(|ui| {
                                    ui.icon(if topic.is_reminder { IconName::AlarmClock } else { IconName::FileText })
                                        .size(13)
                                        .text_color(colors.primary);
                                    ui.text(&topic.title).font_semibold().text_sm();
                                });
                                ui.text(&topic.body).text_size(12.0).muted();
                            });
                        }

                        ui.collapsible("Thêm ghi chú bảng tin").children(|ui| {
                            ui.column().w_fill().gap(6).children(|ui| {
                                ui.text_input(&mut self.new_board_title).placeholder("Tiêu đề").small();
                                ui.text_input(&mut self.new_board_body).placeholder("Nội dung").small();
                                if ui.button("Lưu ghi chú").small().primary().clicked()
                                    && !self.new_board_title.trim().is_empty()
                                {
                                    self.engine.board_topics.insert(
                                        0,
                                        BoardTopic {
                                            id: format!("bd_{}", chrono::Utc::now().timestamp_millis()),
                                            conv_id: conv.id.clone(),
                                            title: self.new_board_title.trim().to_string(),
                                            body: self.new_board_body.trim().to_string(),
                                            author_name: "Bạn".into(),
                                            is_reminder: false,
                                            reminder_ms: None,
                                            created_ms: chrono::Utc::now().timestamp_millis(),
                                        },
                                    );
                                    self.new_board_title.clear();
                                    self.new_board_body.clear();
                                }
                            });
                        });

                        ui.separator();

                        // Shared Media & Files
                        ui.text(self.engine.i18n.t(lang, "FILES_SECTION")).font_semibold().text_sm();
                        let atts: Vec<Attachment> = self
                            .engine
                            .active_messages()
                            .iter()
                            .filter_map(|m| m.attachment.clone())
                            .collect();
                        if atts.is_empty() {
                            ui.text("Chưa có ảnh hoặc tệp").text_sm().muted();
                        } else {
                            for (ai, a) in atts.iter().enumerate() {
                                ui.key(ai, |ui| {
                                    let ico = if a.mime_type.starts_with("image/") {
                                        IconName::Image
                                    } else {
                                        IconName::FileText
                                    };
                                    if ui
                                        .button(format!(
                                            "{} ({})",
                                            truncate_str(&a.name, 20),
                                            zalo_native::zfile::format_bytes(a.size_bytes)
                                        ))
                                        .icon(ico)
                                        .small()
                                        .ghost()
                                        .w_fill()
                                        .clicked()
                                    {
                                        if let Some(lp) = &a.local_path {
                                            if a.mime_type.starts_with("image/") {
                                                open_photo = Some((PathBuf::from(lp), a.name.clone()));
                                            } else {
                                                let _ = zalo_native::zfile::open_with_system(lp);
                                            }
                                        }
                                    }
                                });
                            }
                        }
                    });
                });
            });

        if let Some((p, title)) = open_photo {
            self.photo_viewer.open_file(ui, &p, title);
        }
    }

    // =========================================================================
    // CONTACTS VIEW
    // =========================================================================
    fn render_contacts_view(&mut self, ui: &mut Ui<'_>, colors: &ZaloColors) {
        ui.column().fill().p(20).gap(12).children(|ui| {
            ui.row().w_fill().items_center().gap(12).children(|ui| {
                ui.icon(IconName::Users).size(22).text_color(colors.primary);
                ui.heading("Danh bạ & Nhóm");
                ui.tabs(
                    &mut self.contacts_sub,
                    &[
                        (ContactsSubTab::Friends, format!("Bạn bè ({})", self.engine.friends.len())),
                        (ContactsSubTab::Groups, format!("Nhóm ({})", self.engine.groups.len())),
                        (ContactsSubTab::Requests, format!("Lời mời ({})", self.engine.friend_requests.len())),
                    ],
                );
                ui.spacer();
                if ui.button("Tạo nhóm mới").icon(IconName::UserPlus).primary().clicked() {
                    ui.open_dialog("create_group");
                }
            });
            ui.separator();

            ui.scroll().fill().children(|ui| {
                ui.column().w_fill().gap(8).children(|ui| match self.contacts_sub {
                    ContactsSubTab::Friends => {
                        let friends = self.engine.friends.clone();
                        for f in friends {
                            ui.key(&f.user_id, |ui| {
                                ui.card().w_fill().p(12).children(|ui| {
                                    ui.row().w_fill().gap(12).items_center().children(|ui| {
                                        zalo_avatar(ui, &f.user_id, f.effective_name(), 42.0, f.is_online, false, colors);
                                        ui.column().w_fill().gap(2).children(|ui| {
                                            ui.text(f.effective_name()).font_semibold();
                                            ui.text(format_args!("{} • {}", f.phone, f.status_text)).text_sm().muted();
                                        });
                                        if ui.button("Gọi").icon(IconName::Phone).outline().small().clicked() {
                                            self.engine.call_engine.start_outgoing(
                                                &f.user_id,
                                                f.effective_name(),
                                                CallKind::Audio,
                                                vec![f.user_id.clone()],
                                            );
                                        }
                                        if ui.button("Nhắn tin").icon(IconName::MessageCircle).primary().small().clicked() {
                                            let _ = self.engine.select_conversation(&f.user_id);
                                            self.nav_tab = NavTab::Chats;
                                        }
                                    });
                                });
                            });
                        }
                    }
                    ContactsSubTab::Groups => {
                        let groups = self.engine.groups.clone();
                        for g in groups {
                            ui.key(&g.group_id, |ui| {
                                ui.card().w_fill().p(12).children(|ui| {
                                    ui.row().w_fill().gap(12).items_center().children(|ui| {
                                        zalo_avatar(ui, &g.group_id, &g.name, 42.0, true, false, colors);
                                        ui.column().w_fill().gap(2).children(|ui| {
                                            ui.text(&g.name).font_semibold();
                                            ui.text(format_args!("{} thành viên • {}", g.member_count, g.description))
                                                .text_sm()
                                                .muted();
                                        });
                                        if ui.button("Mở nhóm").icon(IconName::MessageCircle).primary().small().clicked() {
                                            let _ = self.engine.select_conversation(&g.group_id);
                                            self.nav_tab = NavTab::Chats;
                                        }
                                    });
                                });
                            });
                        }
                    }
                    ContactsSubTab::Requests => {
                        let mut accept_idx = None;
                        let mut reject_idx = None;
                        for (i, req) in self.engine.friend_requests.iter().enumerate() {
                            ui.key(&req.user_id, |ui| {
                                ui.card().w_fill().p(12).children(|ui| {
                                    ui.row().w_fill().gap(12).items_center().children(|ui| {
                                        zalo_avatar(ui, &req.user_id, &req.display_name, 42.0, false, false, colors);
                                        ui.column().w_fill().gap(2).children(|ui| {
                                            ui.text(&req.display_name).font_semibold();
                                            ui.text(&req.message).text_sm().muted();
                                        });
                                        if ui.button("Từ chối").outline().small().clicked() {
                                            reject_idx = Some(i);
                                        }
                                        if ui.button("Đồng ý").icon(IconName::Check).primary().small().clicked() {
                                            accept_idx = Some(i);
                                        }
                                    });
                                });
                            });
                        }
                        if let Some(i) = accept_idx {
                            let req = self.engine.friend_requests.remove(i);
                            let friend = Friend {
                                user_id: req.user_id,
                                display_name: req.display_name.clone(),
                                alias: None,
                                phone: String::new(),
                                avatar_url: req.avatar_url,
                                status_text: "Bạn mới".into(),
                                is_online: true,
                                last_online_ms: chrono::Utc::now().timestamp_millis(),
                                is_close_friend: false,
                                is_blocked: false,
                            };
                            let _ = self.engine.storage.upsert_friend(&friend);
                            self.engine.friends.push(friend);
                            ui.toast(format!("Đã kết bạn với {}!", req.display_name)).success();
                        } else if let Some(i) = reject_idx {
                            self.engine.friend_requests.remove(i);
                        }
                    }
                });
            });
        });
    }

    // =========================================================================
    // TO-DO BOARD VIEW
    // =========================================================================
    fn render_todo_view(&mut self, ui: &mut Ui<'_>, colors: &ZaloColors) {
        let mut toggle_id = None;
        let mut del_id = None;

        ui.column().fill().p(20).gap(12).children(|ui| {
            ui.row().w_fill().items_center().gap(10).children(|ui| {
                ui.icon(IconName::SquareCheck).size(22).text_color(colors.primary);
                ui.heading("Zalo To-Do — Quản lý công việc");
                ui.spacer();
                if ui.button("Tạo việc mới").icon(IconName::Plus).primary().clicked() {
                    ui.open_dialog("create_todo");
                }
            });
            ui.separator();

            let todos = self.engine.todos.clone();
            ui.scroll().fill().children(|ui| {
                ui.column().w_fill().pr(12).gap(8).children(|ui| {
                    for t in todos {
                        ui.key(&t.id, |ui| {
                            ui.card().w_fill().p(12).children(|ui| {
                                ui.row().w_fill().gap(12).items_center().children(|ui| {
                                    let mut done = t.done;
                                    if ui.checkbox(&mut done, "").changed() {
                                        toggle_id = Some(t.id.clone());
                                    }
                                    ui.column().w_fill().gap(2).children(|ui| {
                                        if t.done {
                                            ui.text(&t.title).muted();
                                        } else {
                                            ui.text(&t.title).font_semibold();
                                        }
                                        if !t.description.is_empty() {
                                            ui.text(&t.description).text_sm().muted();
                                        }
                                    });
                                    if t.done {
                                        ui.badge("Hoàn thành").success();
                                    } else {
                                        ui.badge("Đang làm").primary();
                                    }
                                    if ui.button("Xóa").icon(IconName::Trash).icon_only().small().ghost().clicked() {
                                        del_id = Some(t.id.clone());
                                    }
                                });
                            });
                        });
                    }
                });
            });
        });

        if let Some(id) = toggle_id {
            self.engine.toggle_todo_item(&id);
        }
        if let Some(id) = del_id {
            self.engine.delete_todo_item(&id);
        }
    }

    // =========================================================================
    // HIGH-PERFORMANCE CPUI TELEMETRY & NATIVE LINUX TOOLS HUB
    // =========================================================================
    fn render_tools_and_perf_view(&mut self, ui: &mut Ui<'_>, colors: &ZaloColors) {
        let sys = self.sys_snapshot.clone();
        let (vi_n, en_n) = self.engine.i18n.entry_count();
        let has_ocr = self.has_ocr;
        let has_ff = self.has_ffmpeg;

        ui.column().fill().p(20).gap(12).children(|ui| {
            ui.row().w_fill().items_center().gap(10).children(|ui| {
                ui.icon(IconName::Zap).size(22).text_color(colors.primary);
                ui.heading("Zalo Rust CPUI Linux — Hiệu suất & Hệ sinh thái Native");
            });
            ui.text(format_args!(
                "{} • Display: {} • {} CPU cores • Zero-GPU CPU Rendering • 454 API endpoints • 89 SQLite tables",
                sys.os_name, sys.display_server, sys.cpu_cores
            ))
            .text_sm()
            .muted();
            ui.separator();

            ui.scroll().fill().children(|ui| {
                ui.column().w_fill().pr(14).gap(14).children(|ui| {
                    // 3x2 Responsive Metric Cards Grid
                    let cards = [
                        ("Bộ nhớ RAM (RSS)", format!("{:.1} MB", self.engine.perf.rss_mb), "CPUI Zero-GPU (vs ~550 MB Electron)"),
                        ("Khởi động lạnh", format!("{:.1} ms", self.engine.perf.startup_ms), "Pure Rust binary"),
                        ("Khung hình CPU", format!("{:.2} ms", self.engine.perf.frame_ms), "Damage-region redraw"),
                        ("SQLite Schema", format!("{} bảng", self.engine.perf.db_tables_count), "WAL + AES-256-CBC + FTS5"),
                        ("Signal E2EE", format!("{} phiên", self.engine.e2ee.session_count()), "X3DH + Double Ratchet"),
                        ("Từ điển i18n", format!("{vi_n} VI / {en_n} EN"), "Nạp từ Zalo 26.11.12"),
                    ];
                    ui.grid_cols(3).w_fill().gap(10).children(|ui| {
                        for (title, val, sub) in cards {
                            ui.card().w_fill().p(12).gap(4).children(|ui| {
                                ui.text(title).text_sm().muted();
                                ui.text(val).text_size(20.0).font_bold().text_color(colors.primary);
                                ui.text(sub).text_size(11.5).muted();
                            });
                        }
                    });

                    // 1-Click Benchmark Runner
                    ui.row().w_fill().gap(10).items_center().children(|ui| {
                        if ui
                            .button("Chạy Benchmark Toàn Diện (SQLite 5k + FTS5 + Crypto + E2EE)")
                            .icon(IconName::Rocket)
                            .primary()
                            .clicked()
                        {
                            let tx = self.async_tx.clone();
                            let w = ui.waker();
                            self.rt.spawn_blocking(move || {
                                if let Ok(rep) = ZaloEngine::run_benchmark_suite() {
                                    let _ = tx.send(AsyncEvent::BenchmarkFinished(rep));
                                    w.wake();
                                }
                            });
                        }
                    });

                    if let Some(b) = &self.modals.last_benchmark {
                        ui.card().w_fill().p(12).gap(4).children(|ui| {
                            ui.text("Kết quả Benchmark Rust Native:").font_semibold();
                            ui.text(format_args!(
                                "• 89 bảng SQLite: {} verified  |  5,000 tin AES+FTS5: {:.1} ms ({:.0} msg/giây)",
                                b.sqlite_89_tables_verified, b.batch_insert_5000_msgs_ms, b.insert_msgs_per_sec
                            ))
                            .text_sm();
                            ui.text(format_args!(
                                "• Tìm kiếm FTS5 tiếng Việt không dấu: {:.0} µs  |  RSS: {:.1} MB",
                                b.vietnamese_fts5_search_us, b.process_rss_mb
                            ))
                            .text_sm();
                            ui.text(format_args!(
                                "• 1,000x ParamsEncryptor: {:.2} ms  |  1,000x WS AES-GCM+Zlib: {:.2} ms  |  500x Signal E2EE: {:.2} ms",
                                b.params_encryptor_1000_ops_ms, b.ws_aes_gcm_zlib_1000_ops_ms, b.signal_e2ee_500_msgs_ms
                            ))
                            .text_sm();
                        });
                    }

                    // 2x4 Native Addons Status Matrix
                    ui.text("Trạng thái 18 Native Addons viết lại bằng Rust Linux:").font_semibold();
                    let addons = [
                        ("zimage / zjxl", true, "Rust image + Lanczos3 + CPUI Bitmap"),
                        ("mp4thumb", has_ff, "FFmpeg / FFprobe"),
                        ("zocr", has_ocr, "Tesseract OCR Linux"),
                        ("zfile / zwalker", true, "Walkdir + MD5/SHA256 + Zstd"),
                        ("zlang", true, "Language Detector + 12,950 VI/EN i18n"),
                        ("sqlite3 / db-cross", true, "Bundled SQLite3 + WAL + FTS5"),
                        ("zcall", self.engine.call_engine.backend.pipewire_active, "PipeWire + WebRTC Signaling"),
                        ("os-sys-info / win-utils", true, "/proc + D-Bus + XDG Portal + Unix Lock"),
                    ];
                    ui.grid_cols(2).w_fill().gap(8).children(|ui| {
                        for (name, ok, desc) in addons {
                            ui.row()
                                .w_fill()
                                .bg(colors.surface)
                                .border(1, colors.border)
                                .rounded_md()
                                .p(8)
                                .gap(8)
                                .items_center()
                                .children(|ui| {
                                    status_dot(ui, if ok { colors.online } else { colors.primary }, 9.0);
                                    ui.text(name).font_semibold().text_sm();
                                    ui.text(format_args!("— {desc}")).text_sm().muted().truncate();
                                });
                        }
                    });

                    // Live Tesseract OCR Tool with XDG File Dialog
                    ui.text("Công cụ OCR Trích xuất văn bản ảnh (Tesseract Linux):").font_semibold();
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        ui.text_input(&mut self.ocr_tool_path)
                            .placeholder("Đường dẫn ảnh PNG/JPG...")
                            .w_fill();
                        if ui.button("Chọn ảnh").icon(IconName::FolderOpen).outline().clicked() {
                            ui.show_file_dialog(
                                "ocr_pick",
                                FileDialog::open_file()
                                    .title("Chọn ảnh chạy OCR")
                                    .filter("Images", &["png", "jpg", "jpeg", "webp"]),
                            );
                        }
                        if ui.button("Chạy OCR").icon(IconName::Type).primary().clicked()
                            && !self.ocr_tool_path.trim().is_empty()
                        {
                            let p = self.ocr_tool_path.trim().to_string();
                            let tx = self.async_tx.clone();
                            let w = ui.waker();
                            self.rt.spawn_blocking(move || {
                                let res = zalo_native::zocr::recognize_image_file(std::path::Path::new(&p))
                                    .map_err(|e| e.to_string());
                                let _ = tx.send(AsyncEvent::OcrFinished { path: p, text: res });
                                w.wake();
                            });
                        }
                    });
                    if !self.ocr_tool_output.is_empty() {
                        ui.textarea(&mut self.ocr_tool_output).multiline(3);
                    }

                    // Quick Message Manager
                    ui.text("Quản lý Tin nhắn nhanh (/shortcut):").font_semibold();
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        ui.text_input(&mut self.new_qm_shortcut).placeholder("/camon").w(120);
                        ui.text_input(&mut self.new_qm_content).placeholder("Nội dung mở rộng...").w_fill();
                        if ui.button("Thêm").icon(IconName::Plus).primary().clicked()
                            && !self.new_qm_shortcut.trim().is_empty()
                        {
                            let _ = self.engine.add_quick_message(
                                self.new_qm_shortcut.trim(),
                                self.new_qm_content.trim(),
                            );
                            self.new_qm_shortcut.clear();
                            self.new_qm_content.clear();
                        }
                    });
                    for q in self.engine.quick_messages.clone() {
                        ui.key(&q.id, |ui| {
                            ui.row().w_fill().gap(8).items_center().children(|ui| {
                                ui.badge(&q.shortcut).primary();
                                ui.text(&q.content).text_sm().w_fill();
                                if ui.button("Xóa").icon(IconName::Close).icon_only().small().ghost().clicked() {
                                    self.engine.delete_quick_message(&q.id);
                                }
                            });
                        });
                    }
                });
            });
        });
    }
}
