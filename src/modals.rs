//! CPUI native modals & overlays (100% VI/EN i18n, zero UI-thread blocking):
//! - 9-Tab Settings Sheet (Generals, Security, Privacy, Sync, Theme, Notifications, Messages, Call, Utilities/Perf)
//! - Create Group, Create Poll, Create/Edit To-Do, Forward Message (multi-select), Signal E2EE Safety Number
//! - Profile & Account Switcher, Label Manager, Hidden Chat PIN, Starred Messages, Add Friend,
//!   Rename Alias, Poll Voters, Contact Card / Location Picker
//! - Floating Active VoIP/Video Call Overlay (Outgoing, Incoming Ringing Accept/Decline, Active, Hold)

use chrono::{Local, TimeZone, Utc};
use cpui::{Appearance, Bitmap, IconName, Place, Side, Ui};
use std::collections::HashSet;

use zalo_core::{BenchmarkReport, E2eeConvState, ZaloEngine};
use zalo_protocol::constants::settings_tab;
use zalo_protocol::models::*;

use crate::theme::{
    bi, color_from_rgb, format_full_time, truncate_str, zalo_avatar, zalo_avatar_with_bitmap,
    ZaloColors,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HiddenPinMode {
    SetPin,
    HideConv(String),
    UnlockHidden,
}

#[derive(Debug, Clone)]
pub struct FoundUserCandidate {
    pub user_id: String,
    pub display_name: String,
    pub phone: String,
    pub avatar_url: String,
}

#[derive(Default)]
pub struct ModalAvatars {
    pub profile: Option<Bitmap>,
    pub add_friend: Option<Bitmap>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardLocTab {
    ContactCard,
    Location,
}

pub struct SyncUiStatus<'a> {
    pub in_progress: bool,
    pub last_sync_time_ms: Option<i64>,
    pub summary: &'a str,
    pub is_live: bool,
}

pub enum ModalAction {
    RunBenchmark,
    RefreshAvDevices,
    SyncSettingsLive,
    SyncMessagesNow,
    RequestMobileSync,
    JumpToBlockedUsers,
    JumpToQuickMessages,
    CreateGroup {
        name: String,
        members: Vec<String>,
    },
    CreatePoll {
        conv_id: String,
        question: String,
        options: Vec<String>,
        allow_multi: bool,
        anonymous: bool,
    },
    SaveTodo {
        edit_id: Option<String>,
        title: String,
        description: String,
        assignee_ids: Vec<String>,
        due_ms: Option<i64>,
        priority: u8,
        conv_id: Option<String>,
    },
    ForwardMessage {
        msg: Message,
        target_conv_ids: Vec<String>,
    },
    UpdateProfile {
        display_name: String,
        status_text: String,
    },
    SwitchAccount(String),
    Logout,
    CreateLabel {
        name: String,
        color_rgb: [u8; 3],
    },
    UpdateLabel {
        id: i32,
        name: String,
        color_rgb: [u8; 3],
    },
    DeleteLabel(i32),
    HiddenPinSubmit {
        mode: HiddenPinMode,
        pin: String,
    },
    JumpToMessage {
        conv_id: String,
        msg_id: String,
    },
    SearchUserToAdd(String),
    SendFriendRequest {
        user_id: String,
        display_name: String,
        phone: String,
        message: String,
    },
    UpdateFriendAlias {
        user_id: String,
        alias: Option<String>,
    },
    SendContactCard {
        conv_id: String,
        contact_uid: String,
        display_name: String,
        phone: String,
    },
    SendLocation {
        conv_id: String,
        lat: f64,
        lon: f64,
        label: String,
    },
}

const LABEL_SWATCHES: [[u8; 3]; 8] = [
    [0x00, 0x68, 0xFF],
    [0xEF, 0x44, 0x44],
    [0x22, 0xC5, 0x5E],
    [0xF5, 0x9E, 0x0B],
    [0x8B, 0x5C, 0xF6],
    [0xEC, 0x48, 0x99],
    [0x14, 0xB8, 0xA6],
    [0x64, 0x74, 0x8B],
];

pub struct ModalsState {
    pub settings_tab: i32,
    pub last_benchmark: Option<BenchmarkReport>,
    pub benchmark_running: bool,
    pub settings_notice: Option<String>,
    pub cached_disk_usage: Option<(u64, u64)>,
    pub settings_pin_input: String,

    pub group_name: String,
    pub selected_members: HashSet<String>,

    pub poll_question: String,
    pub poll_options: Vec<String>,
    pub poll_multi: bool,
    pub poll_anon: bool,

    pub todo_edit_id: Option<String>,
    pub todo_title: String,
    pub todo_desc: String,
    pub todo_assignees: HashSet<String>,
    pub todo_due_preset: u8,
    pub todo_priority: u8,

    pub e2ee_modal_conv: Option<String>,

    pub forward_msg: Option<Message>,
    pub forward_search: String,
    pub forward_targets: HashSet<String>,

    pub profile_name_edit: String,
    pub profile_status_edit: String,

    pub label_edit_id: Option<i32>,
    pub label_name_input: String,
    pub label_color_rgb: [u8; 3],

    pub hidden_pin_mode: Option<HiddenPinMode>,
    pub hidden_pin_input: String,
    pub hidden_pin_error: Option<String>,

    pub add_friend_query: String,
    pub add_friend_searching: bool,
    pub add_friend_result: Option<FoundUserCandidate>,
    pub add_friend_intro: String,
    pub add_friend_notice: Option<String>,

    pub alias_target_uid: Option<String>,
    pub alias_target_name: String,
    pub alias_input: String,

    pub voters_poll: Option<Poll>,

    pub card_loc_tab: CardLocTab,
    pub loc_lat_input: String,
    pub loc_lon_input: String,
    pub loc_label_input: String,
}

impl Default for ModalsState {
    fn default() -> Self {
        Self::new()
    }
}

impl ModalsState {
    pub fn new() -> Self {
        Self {
            settings_tab: settings_tab::GENERALS,
            last_benchmark: None,
            benchmark_running: false,
            settings_notice: None,
            cached_disk_usage: None,
            settings_pin_input: String::new(),
            group_name: String::new(),
            selected_members: HashSet::new(),
            poll_question: String::new(),
            poll_options: vec!["".into(), "".into(), "".into()],
            poll_multi: true,
            poll_anon: false,
            todo_edit_id: None,
            todo_title: String::new(),
            todo_desc: String::new(),
            todo_assignees: HashSet::new(),
            todo_due_preset: 3,
            todo_priority: 1,
            e2ee_modal_conv: None,
            forward_msg: None,
            forward_search: String::new(),
            forward_targets: HashSet::new(),
            profile_name_edit: String::new(),
            profile_status_edit: String::new(),
            label_edit_id: None,
            label_name_input: String::new(),
            label_color_rgb: LABEL_SWATCHES[0],
            hidden_pin_mode: None,
            hidden_pin_input: String::new(),
            hidden_pin_error: None,
            add_friend_query: String::new(),
            add_friend_searching: false,
            add_friend_result: None,
            add_friend_intro: "Xin chào, kết bạn với mình nhé!".into(),
            add_friend_notice: None,
            alias_target_uid: None,
            alias_target_name: String::new(),
            alias_input: String::new(),
            voters_poll: None,
            card_loc_tab: CardLocTab::ContactCard,
            loc_lat_input: "10.776889".into(),
            loc_lon_input: "106.700806".into(),
            loc_label_input: "TP. Hồ Chí Minh".into(),
        }
    }

    pub fn open_create_todo(&mut self, ui: &mut Ui<'_>, my_uid: &str) {
        self.todo_edit_id = None;
        self.todo_title.clear();
        self.todo_desc.clear();
        self.todo_assignees.clear();
        if !my_uid.is_empty() {
            self.todo_assignees.insert(my_uid.to_string());
        }
        self.todo_due_preset = 3;
        self.todo_priority = 1;
        ui.open_dialog("create_todo");
    }

    pub fn open_edit_todo(&mut self, ui: &mut Ui<'_>, item: &TodoItem) {
        self.todo_edit_id = Some(item.id.clone());
        self.todo_title = item.title.clone();
        self.todo_desc = item.description.clone();
        self.todo_assignees = item.assignee_ids.iter().cloned().collect();
        self.todo_due_preset = if item.due_ms.is_some() { 3 } else { 0 };
        self.todo_priority = item.priority.min(2);
        ui.open_dialog("create_todo");
    }

    pub fn open_forward(&mut self, ui: &mut Ui<'_>, msg: Message) {
        self.forward_msg = Some(msg);
        self.forward_search.clear();
        self.forward_targets.clear();
        ui.open_dialog("forward_msg");
    }

    pub fn open_profile(&mut self, ui: &mut Ui<'_>, engine: &ZaloEngine) {
        if let Some(sess) = &engine.session {
            self.profile_name_edit = sess.profile.display_name.clone();
            self.profile_status_edit = sess.profile.status_text.clone();
        }
        ui.open_dialog("profile_account");
    }

    pub fn open_hidden_pin(&mut self, ui: &mut Ui<'_>, mode: HiddenPinMode) {
        self.hidden_pin_mode = Some(mode);
        self.hidden_pin_input.clear();
        self.hidden_pin_error = None;
        ui.open_dialog("hidden_pin");
    }

    pub fn open_rename_alias(&mut self, ui: &mut Ui<'_>, f: &Friend) {
        self.alias_target_uid = Some(f.user_id.clone());
        self.alias_target_name = f.display_name.clone();
        self.alias_input = f.alias.clone().unwrap_or_default();
        ui.open_dialog("rename_alias");
    }

    pub fn open_add_friend(&mut self, ui: &mut Ui<'_>, lang: Language) {
        self.add_friend_query.clear();
        self.add_friend_searching = false;
        self.add_friend_result = None;
        self.add_friend_notice = None;
        self.add_friend_intro = bi(
            lang,
            "Xin chào, kết bạn với mình nhé!",
            "Hi, let's connect on Zalo!",
        )
        .to_string();
        ui.open_dialog("add_friend");
    }

    pub fn open_poll_voters(&mut self, ui: &mut Ui<'_>, poll: Poll) {
        self.voters_poll = Some(poll);
        ui.open_dialog("poll_voters");
    }

    pub fn show_all(
        &mut self,
        ui: &mut Ui<'_>,
        engine: &mut ZaloEngine,
        colors: &ZaloColors,
        sync_status: &SyncUiStatus<'_>,
        avatars: &ModalAvatars,
    ) -> Vec<ModalAction> {
        let mut actions = Vec::new();
        self.show_settings_sheet(ui, engine, sync_status, &mut actions);
        self.show_create_group_dialog(ui, engine, &mut actions);
        self.show_create_poll_dialog(ui, engine, &mut actions);
        self.show_create_todo_dialog(ui, engine, &mut actions);
        self.show_e2ee_dialog(ui, engine, colors);
        self.show_forward_dialog(ui, engine, &mut actions);
        self.show_profile_account_dialog(ui, engine, colors, avatars.profile.as_ref(), &mut actions);
        self.show_label_manager_dialog(ui, engine, &mut actions);
        self.show_hidden_pin_dialog(ui, engine, &mut actions);
        self.show_starred_messages_dialog(ui, engine, colors, &mut actions);
        self.show_add_friend_dialog(ui, engine, colors, avatars.add_friend.as_ref(), &mut actions);
        self.show_rename_alias_dialog(ui, engine, &mut actions);
        self.show_poll_voters_dialog(ui, engine);
        self.show_card_location_dialog(ui, engine, &mut actions);
        self.show_call_overlay(ui, engine, colors);
        actions
    }

    fn show_settings_sheet(
        &mut self,
        ui: &mut Ui<'_>,
        engine: &mut ZaloEngine,
        sync_status: &SyncUiStatus<'_>,
        actions: &mut Vec<ModalAction>,
    ) {
        let lang = engine.settings.language;
        let title = engine.i18n.t(lang, "NAV_SETTINGS").to_string();
        let mut close_now = false;

        ui.sheet("settings")
            .title(title)
            .description("Zalo PC 26.11.12 — Rust CPUI Native Linux")
            .side(Side::Right)
            .size(680)
            .children(|ui| {
                ui.row().fill().gap(14).children(|ui| {
                    // Left 9-tab navigation column
                    ui.column().w(184).h_fill().gap(2).children(|ui| {
                        let tabs = [
                            (settings_tab::GENERALS, IconName::Settings, "SETTINGS_GENERAL"),
                            (settings_tab::SECURITY, IconName::ShieldCheck, "SETTINGS_SECURITY"),
                            (settings_tab::PRIVACY, IconName::Eye, "SETTINGS_PRIVACY"),
                            (settings_tab::SYNC, IconName::Sync, "SETTINGS_SYNC"),
                            (settings_tab::THEME, IconName::Palette, "SETTINGS_THEME"),
                            (settings_tab::NOTIFICATIONS, IconName::Bell, "SETTINGS_NOTI"),
                            (settings_tab::MESSAGES, IconName::MessageSquare, "SETTINGS_MESSAGES"),
                            (settings_tab::CALL, IconName::Phone, "SETTINGS_CALL"),
                            (settings_tab::UTILITIES, IconName::Zap, "SETTINGS_UTILITIES"),
                        ];
                        for (id, ico, key) in tabs {
                            let label = engine.i18n.t(lang, key).to_string();
                            ui.sidebar_item(&mut self.settings_tab, id, label).icon(ico);
                        }
                    });

                    let divider_col =
                        crate::theme::ZaloColors::for_theme(engine.settings.theme).border;
                    ui.row()
                        .w(1.0)
                        .h_fill()
                        .bg(divider_col)
                        .children(|_| {});

                    // Right tab content
                    ui.scroll().fill().pr(6).children(|ui| {
                        let mut changed = false;
                        ui.column().w_fill().gap(10).children(|ui| match self.settings_tab {
                            settings_tab::GENERALS => {
                                ui.heading(engine.i18n.t(lang, "SETTINGS_GENERAL"));

                                ui.row().gap(8).items_center().children(|ui| {
                                    ui.text(format!("{}:", engine.i18n.t(lang, "SETTINGS_LANGUAGE")));
                                    if ui
                                        .tabs(
                                            &mut engine.settings.language,
                                            &[
                                                (Language::Vietnamese, "Tiếng Việt"),
                                                (Language::English, "English"),
                                            ],
                                        )
                                        .changed()
                                    {
                                        engine.refresh_status_banner_for_language();
                                        changed = true;
                                    }
                                });

                                let mut domain_val = engine.settings.domain.clone();
                                ui.row().gap(8).items_center().children(|ui| {
                                    ui.text(format!("{}:", engine.i18n.t(lang, "SETTINGS_SERVER")));
                                    if ui
                                        .tabs(
                                            &mut domain_val,
                                            &[
                                                ("zalo.me".to_string(), "VN (zalo.me)"),
                                                ("zaloapp.com".to_string(), "Intl (zaloapp.com)"),
                                            ],
                                        )
                                        .changed()
                                    {
                                        match engine.update_domain(&domain_val) {
                                            Ok(()) => {
                                                self.settings_notice = Some(format!(
                                                    "{} {domain_val}",
                                                    bi(lang, "Đã chuyển máy chủ sang", "Switched server to")
                                                ));
                                            }
                                            Err(e) => {
                                                self.settings_notice = Some(format!(
                                                    "{}: {e}",
                                                    bi(lang, "Lỗi đổi máy chủ", "Domain error")
                                                ));
                                            }
                                        }
                                    }
                                });

                                let mut autostart = engine.settings.launch_on_startup;
                                if ui
                                    .switch(&mut autostart, engine.i18n.t(lang, "SETTINGS_AUTOSTART"))
                                    .changed()
                                {
                                    match engine.set_launch_on_startup(autostart) {
                                        Ok(()) => {
                                            self.settings_notice = Some(
                                                if autostart {
                                                    bi(
                                                        lang,
                                                        "Đã bật khởi chạy cùng Linux (~/.config/autostart/zalo-rust.desktop)",
                                                        "Enabled Linux autostart (~/.config/autostart/zalo-rust.desktop)",
                                                    )
                                                } else {
                                                    bi(
                                                        lang,
                                                        "Đã tắt khởi chạy cùng Linux",
                                                        "Disabled Linux autostart",
                                                    )
                                                }
                                                .to_string(),
                                            );
                                        }
                                        Err(e) => {
                                            self.settings_notice = Some(format!(
                                                "{}: {e}",
                                                bi(lang, "Lỗi autostart", "Autostart error")
                                            ));
                                        }
                                    }
                                }

                                changed |= ui
                                    .switch(
                                        &mut engine.settings.close_to_tray,
                                        engine.i18n.t(lang, "SETTINGS_CLOSE_TO_TRAY"),
                                    )
                                    .changed();

                                ui.text(bi(lang, "Thư mục tải xuống:", "Download folder:"))
                                    .text_sm()
                                    .muted();
                                changed |= ui
                                    .text_input(&mut engine.settings.download_dir)
                                    .placeholder(bi(lang, "~/Downloads", "~/Downloads"))
                                    .small()
                                    .w_fill()
                                    .changed();

                                ui.text(bi(lang, "Proxy HTTP/SOCKS (tùy chọn):", "HTTP/SOCKS Proxy (optional):"))
                                    .text_sm()
                                    .muted();
                                let mut proxy_val = engine.settings.proxy_url.clone();
                                if ui
                                    .text_input(&mut proxy_val)
                                    .placeholder("http://127.0.0.1:8080")
                                    .small()
                                    .w_fill()
                                    .changed()
                                {
                                    engine.settings.proxy_url = proxy_val.clone();
                                    match engine.update_proxy(&proxy_val) {
                                        Ok(()) => {
                                            self.settings_notice = Some(if proxy_val.trim().is_empty() {
                                                bi(lang, "Đã tắt proxy HTTP/SOCKS", "HTTP/SOCKS proxy disabled").into()
                                            } else {
                                                format!("{}: {}", bi(lang, "Đã áp dụng proxy", "Applied proxy"), proxy_val.trim())
                                            });
                                        }
                                        Err(e) => {
                                            self.settings_notice = Some(format!(
                                                "{}: {e}",
                                                bi(lang, "Proxy không hợp lệ", "Invalid proxy")
                                            ));
                                        }
                                    }
                                    changed = true;
                                }

                                if ui
                                    .button(engine.i18n.t(lang, "SETTINGS_INSTALL_DESKTOP"))
                                    .icon(IconName::Download)
                                    .outline()
                                    .clicked()
                                {
                                    if let Ok(exe) = std::env::current_exe() {
                                        match zalo_native::os_linux::install_desktop_entry(
                                            &exe,
                                            engine.settings.launch_on_startup,
                                        ) {
                                            Ok(p) => {
                                                self.settings_notice = Some(format!(
                                                    "{} {}",
                                                    bi(lang, "Đã cài", "Installed"),
                                                    p.display()
                                                ));
                                                ui.toast(bi(
                                                    lang,
                                                    "Đã cài đặt lối tắt Linux .desktop",
                                                    "Installed Linux .desktop entry",
                                                ))
                                                .success();
                                            }
                                            Err(e) => {
                                                self.settings_notice = Some(format!(
                                                    "{}: {e}",
                                                    bi(lang, "Lỗi", "Error")
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                            settings_tab::SECURITY => {
                                ui.heading(engine.i18n.t(lang, "SETTINGS_SECURITY"));
                                ui.text(format_args!("Linux Client IMEI: {}", engine.api.imei()))
                                    .mono()
                                    .text_sm();
                                ui.text(format_args!(
                                    "{}: {}  •  Registration ID: {}",
                                    bi(lang, "Phiên Signal E2EE", "Signal E2EE Sessions"),
                                    engine.e2ee.session_count(),
                                    engine.e2ee.identity.registration_id
                                ))
                                .muted();
                                changed |= ui
                                    .switch(
                                        &mut engine.settings.e2ee_default_new_chats,
                                        engine.i18n.t(lang, "SETTINGS_E2EE_AUTO"),
                                    )
                                    .changed();
                                ui.text(bi(
                                    lang,
                                    "CSDL cục bộ: AES-256-CBC (v1) + SQLite WAL 89 bảng",
                                    "Local DB: AES-256-CBC (v1) + 89-table SQLite WAL",
                                ))
                                .text_sm()
                                .muted();

                                ui.separator();
                                ui.text(bi(
                                    lang,
                                    "Mã PIN Trò chuyện ẩn (tối thiểu 4 ký tự):",
                                    "Hidden Chat PIN (at least 4 characters):",
                                ))
                                .font_semibold()
                                .text_sm();
                                let has_pin = !engine.settings.hidden_chat_pin_hash.is_empty();
                                ui.text(if has_pin {
                                    bi(lang, "Trạng thái: Đã đặt mã PIN", "Status: PIN configured")
                                } else {
                                    bi(lang, "Trạng thái: Chưa đặt mã PIN", "Status: No PIN set yet")
                                })
                                .text_sm()
                                .muted();
                                ui.row().w_fill().gap(8).items_center().children(|ui| {
                                    ui.text_input(&mut self.settings_pin_input)
                                        .placeholder(bi(lang, "Nhập mã PIN mới...", "Enter new PIN..."))
                                        .password()
                                        .revealable()
                                        .small()
                                        .w_fill();
                                    if ui
                                        .button(if has_pin {
                                            bi(lang, "Đổi PIN", "Change PIN")
                                        } else {
                                            bi(lang, "Đặt PIN", "Set PIN")
                                        })
                                        .icon(IconName::Key)
                                        .small()
                                        .primary()
                                        .clicked()
                                    {
                                        match engine.set_hidden_chat_pin(&self.settings_pin_input) {
                                            Ok(()) => {
                                                self.settings_pin_input.clear();
                                                self.settings_notice = Some(
                                                    bi(
                                                        lang,
                                                        "Đã lưu mã PIN trò chuyện ẩn!",
                                                        "Hidden chat PIN saved!",
                                                    )
                                                    .to_string(),
                                                );
                                                ui.toast(bi(
                                                    lang,
                                                    "Đã cập nhật mã PIN!",
                                                    "PIN updated!",
                                                ))
                                                .success();
                                            }
                                            Err(e) => {
                                                self.settings_notice = Some(e.to_string());
                                            }
                                        }
                                    }
                                });
                            }
                            settings_tab::PRIVACY => {
                                ui.heading(engine.i18n.t(lang, "SETTINGS_PRIVACY"));
                                changed |= ui
                                    .switch(
                                        &mut engine.settings.send_seen_receipts,
                                        engine.i18n.t(lang, "SETTINGS_SEEN_RECEIPTS"),
                                    )
                                    .changed();
                                changed |= ui
                                    .switch(
                                        &mut engine.settings.send_typing_indicator,
                                        engine.i18n.t(lang, "SETTINGS_TYPING_INDICATOR"),
                                    )
                                    .changed();
                                ui.separator();
                                ui.row().gap(8).flex_wrap().children(|ui| {
                                    if ui
                                        .button(format!(
                                            "{} ({})",
                                            bi(lang, "Danh sách đã chặn", "Blocked Users"),
                                            engine.blocked_friends.len()
                                        ))
                                        .icon(IconName::Ban)
                                        .outline()
                                        .clicked()
                                    {
                                        actions.push(ModalAction::JumpToBlockedUsers);
                                        close_now = true;
                                    }
                                    if ui
                                        .button(bi(
                                            lang,
                                            "Đồng bộ cài đặt lên máy chủ",
                                            "Sync Settings to Server",
                                        ))
                                        .icon(IconName::Sync)
                                        .primary()
                                        .clicked()
                                    {
                                        actions.push(ModalAction::SyncSettingsLive);
                                    }
                                });
                            }
                            settings_tab::SYNC => {
                                ui.heading(engine.i18n.t(lang, "SETTINGS_SYNC"));

                                ui.card().w_fill().p(12).children(|ui| {
                                    ui.column().w_fill().gap(8).children(|ui| {
                                        ui.row().w_fill().gap(8).items_center().children(|ui| {
                                            ui.icon(IconName::Sync).size(18);
                                            ui.text(bi(lang, "Đồng bộ tin nhắn", "Message Sync"))
                                                .font_semibold();
                                            ui.spacer();
                                            ui.badge(if sync_status.in_progress {
                                                bi(lang, "Đang đồng bộ...", "Syncing...")
                                            } else if sync_status.is_live {
                                                bi(lang, "Sẵn sàng", "Ready")
                                            } else {
                                                "Demo"
                                            });
                                        });

                                        let status_line = if sync_status.in_progress {
                                            bi(
                                                lang,
                                                "Đang tải danh sách nhóm, tin nhắn gần nhất và Cloud...",
                                                "Syncing groups, recent messages, and Cloud...",
                                            )
                                            .to_string()
                                        } else if let Some(ts) = sync_status.last_sync_time_ms {
                                            let when = format_full_time(ts);
                                            if sync_status.summary.is_empty() {
                                                format!(
                                                    "{}: {when}",
                                                    bi(lang, "Lần đồng bộ gần nhất", "Last synced")
                                                )
                                            } else {
                                                format!(
                                                    "{}: {when} ({})",
                                                    bi(lang, "Lần đồng bộ gần nhất", "Last synced"),
                                                    sync_status.summary
                                                )
                                            }
                                        } else {
                                            bi(
                                                lang,
                                                "Chưa thực hiện đồng bộ thủ công trong phiên này.",
                                                "No manual sync run yet in this session.",
                                            )
                                            .to_string()
                                        };
                                        ui.text(status_line).text_sm().muted();

                                        ui.text(format_args!(
                                            "{}: {}  •  {}: {}",
                                            bi(lang, "Hội thoại", "Conversations"),
                                            engine.conversations.len(),
                                            bi(lang, "Tin nhắn cục bộ", "Local messages"),
                                            engine.perf.cached_messages
                                        ))
                                        .text_sm()
                                        .muted();

                                        ui.row().gap(8).flex_wrap().children(|ui| {
                                            if ui
                                                .button(bi(
                                                    lang,
                                                    "Đồng bộ tin nhắn ngay",
                                                    "Sync Messages Now",
                                                ))
                                                .icon(IconName::Sync)
                                                .primary()
                                                .disabled(sync_status.in_progress)
                                                .clicked()
                                            {
                                                actions.push(ModalAction::SyncMessagesNow);
                                            }
                                            if ui
                                                .button(bi(
                                                    lang,
                                                    "Đồng bộ từ điện thoại",
                                                    "Sync from Phone",
                                                ))
                                                .icon(IconName::Phone)
                                                .outline()
                                                .disabled(sync_status.in_progress)
                                                .clicked()
                                            {
                                                actions.push(ModalAction::RequestMobileSync);
                                            }
                                        });
                                    });
                                });

                                ui.text(format_args!("SQLite: {}", engine.storage.db_path().display()))
                                    .text_sm()
                                    .mono();
                                ui.text(format_args!(
                                    "{}: {} / 89  •  {}: {}",
                                    bi(lang, "Bảng đã khởi tạo", "Initialized tables"),
                                    engine.perf.db_tables_count,
                                    bi(lang, "Tin nhắn cục bộ", "Local messages"),
                                    engine.perf.cached_messages
                                ))
                                .muted();

                                if self.cached_disk_usage.is_none() {
                                    if let Ok(du) =
                                        zalo_native::zfile::get_disk_usage(&engine.data_dir)
                                    {
                                        self.cached_disk_usage = Some((du.available, du.total));
                                    }
                                }
                                if let Some((avail, total)) = self.cached_disk_usage {
                                    ui.text(format_args!(
                                        "{}: {} / {}",
                                        bi(lang, "Dung lượng ổ đĩa trống", "Disk free space"),
                                        zalo_native::zfile::format_bytes(avail),
                                        zalo_native::zfile::format_bytes(total)
                                    ))
                                    .text_sm()
                                    .muted();
                                }

                                ui.row().gap(8).flex_wrap().children(|ui| {
                                    if ui
                                        .button(engine.i18n.t(lang, "SETTINGS_VACUUM_DB"))
                                        .icon(IconName::Database)
                                        .outline()
                                        .clicked()
                                    {
                                        match engine.storage.vacuum() {
                                            Ok(()) => {
                                                ui.toast(bi(
                                                    lang,
                                                    "Đã tối ưu hóa SQLite WAL",
                                                    "SQLite WAL optimized",
                                                ))
                                                .success();
                                            }
                                            Err(e) => {
                                                ui.toast(format!("VACUUM: {e}")).danger();
                                            }
                                        };
                                    }
                                    if ui
                                        .button(bi(
                                            lang,
                                            "Dọn bộ nhớ đệm (ZWalker)",
                                            "Clean Cache (ZWalker)",
                                        ))
                                        .icon(IconName::Trash)
                                        .outline()
                                        .clicked()
                                    {
                                        match engine.clean_cache_with_zwalker() {
                                            Ok((files, bytes)) => {
                                                let msg = format!(
                                                    "{} {} {} ({})",
                                                    bi(lang, "Đã dọn", "Cleaned"),
                                                    files,
                                                    bi(lang, "tệp rác", "unreferenced files"),
                                                    zalo_native::zfile::format_bytes(bytes)
                                                );
                                                self.settings_notice = Some(msg.clone());
                                                self.cached_disk_usage = None;
                                                ui.toast(msg).success();
                                            }
                                            Err(e) => {
                                                self.settings_notice = Some(format!(
                                                    "{}: {e}",
                                                    bi(lang, "Lỗi dọn cache", "Cache cleanup error")
                                                ));
                                            }
                                        }
                                    }
                                });
                            }
                            settings_tab::THEME => {
                                ui.heading(engine.i18n.t(lang, "SETTINGS_THEME"));
                                if ui
                                    .tabs(
                                        &mut engine.settings.theme,
                                        &[
                                            (
                                                AppTheme::Light,
                                                engine.i18n.t(lang, "SETTINGS_THEME_LIGHT"),
                                            ),
                                            (
                                                AppTheme::Dark,
                                                engine.i18n.t(lang, "SETTINGS_THEME_DARK"),
                                            ),
                                        ],
                                    )
                                    .changed()
                                {
                                    changed = true;
                                    ui.set_appearance(match engine.settings.theme {
                                        AppTheme::Light => Appearance::Light,
                                        AppTheme::Dark => Appearance::Dark,
                                    });
                                }
                                ui.text(format_args!(
                                    "{}: {:.0}%",
                                    engine.i18n.t(lang, "SETTINGS_FONT_SCALE"),
                                    engine.settings.font_scale * 100.0
                                ))
                                .muted();
                                if ui
                                    .slider(&mut engine.settings.font_scale, 0.85..=1.25)
                                    .w(240)
                                    .changed()
                                {
                                    changed = true;
                                    ui.set_zoom(engine.settings.font_scale);
                                }
                            }
                            settings_tab::NOTIFICATIONS => {
                                ui.heading(engine.i18n.t(lang, "SETTINGS_NOTI"));
                                changed |= ui
                                    .switch(
                                        &mut engine.settings.notifications_enabled,
                                        engine.i18n.t(lang, "SETTINGS_NOTI_ENABLE"),
                                    )
                                    .changed();
                                changed |= ui
                                    .switch(
                                        &mut engine.settings.notification_preview,
                                        engine.i18n.t(lang, "SETTINGS_NOTI_PREVIEW"),
                                    )
                                    .changed();
                                changed |= ui
                                    .switch(
                                        &mut engine.settings.notification_sound,
                                        engine.i18n.t(lang, "SETTINGS_NOTI_SOUND"),
                                    )
                                    .changed();
                                if ui
                                    .button(engine.i18n.t(lang, "SETTINGS_NOTI_TEST"))
                                    .icon(IconName::Bell)
                                    .outline()
                                    .clicked()
                                {
                                    let ok = zalo_native::os_linux::send_desktop_notification(
                                        "Zalo Rust CPUI",
                                        bi(
                                            lang,
                                            "Thông báo Linux D-Bus hoạt động hoàn hảo!",
                                            "Linux D-Bus desktop notifications work!",
                                        ),
                                    );
                                    let chime_ok = if engine.settings.notification_sound {
                                        zalo_native::zaudio::play_notification_chime().is_ok()
                                    } else {
                                        false
                                    };
                                    if ok || chime_ok {
                                        ui.toast(bi(
                                            lang,
                                            "Đã gửi thông báo D-Bus & âm thanh!",
                                            "Sent D-Bus notification & chime!",
                                        ))
                                        .success();
                                    } else {
                                        ui.toast(bi(
                                            lang,
                                            "Không tìm thấy daemon thông báo trên phiên hiện tại",
                                            "No desktop notification daemon found in current session",
                                        ))
                                        .warning();
                                    }
                                }
                            }
                            settings_tab::MESSAGES => {
                                ui.heading(engine.i18n.t(lang, "SETTINGS_MESSAGES"));
                                changed |= ui
                                    .switch(
                                        &mut engine.settings.enter_to_send,
                                        engine.i18n.t(lang, "SETTINGS_ENTER_SEND"),
                                    )
                                    .changed();
                                ui.text(bi(
                                    lang,
                                    "Mẹo: Nhấn Shift+Enter để xuống dòng khi soạn tin nhắn.",
                                    "Tip: Press Shift+Enter to insert a newline while composing.",
                                ))
                                .text_sm()
                                .muted();

                                let mut dl_mb = (engine.settings.auto_download_media_mb as f32).clamp(1.0, 100.0);
                                ui.text(format_args!(
                                    "{}: {} MB",
                                    bi(lang, "Tự động tải ảnh/tệp nhỏ hơn", "Auto-download media up to"),
                                    dl_mb.round() as u64
                                ))
                                .text_sm()
                                .muted();
                                if ui.slider(&mut dl_mb, 1.0..=100.0).w(240).changed() {
                                    engine.settings.auto_download_media_mb = dl_mb.round() as u64;
                                    changed = true;
                                }

                                if ui
                                    .button(bi(
                                        lang,
                                        "Quản lý Tin nhắn nhanh (/shortcut)",
                                        "Manage Quick Messages (/shortcut)",
                                    ))
                                    .icon(IconName::Zap)
                                    .outline()
                                    .clicked()
                                {
                                    actions.push(ModalAction::JumpToQuickMessages);
                                    close_now = true;
                                }
                            }
                            settings_tab::CALL => {
                                ui.heading(bi(
                                    lang,
                                    "Cuộc gọi VoIP / Video (PipeWire + GStreamer)",
                                    "VoIP / Video Calls (PipeWire + GStreamer)",
                                ));
                                let b = engine.call_engine.backend.clone();
                                ui.text(format_args!(
                                    "PipeWire: {}  •  PulseAudio: {}  •  GStreamer WebRTC: {}",
                                    if b.pipewire_active {
                                        bi(lang, "Sẵn sàng", "Ready")
                                    } else {
                                        bi(lang, "Tắt", "Off")
                                    },
                                    if b.pulseaudio_active {
                                        bi(lang, "Sẵn sàng", "Ready")
                                    } else {
                                        bi(lang, "Tắt", "Off")
                                    },
                                    if b.gstreamer_webrtc_ready {
                                        bi(lang, "Sẵn sàng", "Ready")
                                    } else {
                                        bi(lang, "Chỉ Signaling", "Signaling Only")
                                    },
                                ));
                                ui.text(format_args!("Codecs: {}", b.supported_codecs.join(", ")))
                                    .muted()
                                    .text_sm();

                                if ui
                                    .button(bi(lang, "Quét lại thiết bị âm thanh/camera", "Refresh Audio/Video Devices"))
                                    .icon(IconName::Refresh)
                                    .small()
                                    .outline()
                                    .clicked()
                                {
                                    actions.push(ModalAction::RefreshAvDevices);
                                }

                                let mics = engine.call_engine.devices.microphones.clone();
                                ui.text(format!("{}:", engine.i18n.t(lang, "SETTINGS_MIC_DEVICE")))
                                    .font_semibold()
                                    .text_sm();
                                if mics.is_empty() {
                                    ui.text(bi(lang, "(Không tìm thấy micro qua pactl)", "(No microphones detected via pactl)"))
                                        .text_sm()
                                        .muted();
                                } else {
                                    for (mi, d) in mics.iter().enumerate() {
                                        let active = engine.call_engine.selected_mic.as_deref() == Some(d.name.as_str());
                                        ui.key(("mic", mi), |ui| {
                                            let btn = ui.button(truncate_str(&d.name, 46)).icon(IconName::Mic).small().w_fill();
                                            let hit = if active { btn.primary().clicked() } else { btn.outline().clicked() };
                                            if hit {
                                                engine.call_engine.select_audio_devices(Some(d.name.clone()), None);
                                            }
                                        });
                                    }
                                }

                                let spks = engine.call_engine.devices.speakers.clone();
                                ui.text(format!("{}:", engine.i18n.t(lang, "SETTINGS_SPEAKER_DEVICE")))
                                    .font_semibold()
                                    .text_sm();
                                if spks.is_empty() {
                                    ui.text(bi(lang, "(Không tìm thấy loa qua pactl)", "(No speakers detected via pactl)"))
                                        .text_sm()
                                        .muted();
                                } else {
                                    for (si, d) in spks.iter().enumerate() {
                                        let active = engine.call_engine.selected_speaker.as_deref() == Some(d.name.as_str());
                                        ui.key(("spk", si), |ui| {
                                            let btn = ui.button(truncate_str(&d.name, 46)).icon(IconName::VolumeHigh).small().w_fill();
                                            let hit = if active { btn.primary().clicked() } else { btn.outline().clicked() };
                                            if hit {
                                                engine.call_engine.select_audio_devices(None, Some(d.name.clone()));
                                            }
                                        });
                                    }
                                }

                                let cams = engine.call_engine.devices.cameras.clone();
                                ui.text(format!("{}:", engine.i18n.t(lang, "SETTINGS_CAMERA_DEVICE")))
                                    .font_semibold()
                                    .text_sm();
                                if cams.is_empty() {
                                    ui.text(bi(lang, "(Không tìm thấy camera /dev/video*)", "(No /dev/video* cameras found)"))
                                        .text_sm()
                                        .muted();
                                } else {
                                    for (ci, d) in cams.iter().enumerate() {
                                        let active = engine.call_engine.selected_camera.as_deref() == Some(d.id.as_str());
                                        ui.key(("cam", ci), |ui| {
                                            let btn = ui
                                                .button(format!("{} ({})", truncate_str(&d.name, 34), d.id))
                                                .icon(IconName::Video)
                                                .small()
                                                .w_fill();
                                            let hit = if active { btn.primary().clicked() } else { btn.outline().clicked() };
                                            if hit {
                                                engine.call_engine.select_camera(Some(d.id.clone()));
                                            }
                                        });
                                    }
                                }
                            }
                            settings_tab::UTILITIES | _ => {
                                ui.heading(bi(
                                    lang,
                                    "Hiệu suất CPUI (CPU-Rendered, Zero GPU Bloat)",
                                    "CPUI Performance (CPU-Rendered, Zero GPU Bloat)",
                                ));
                                ui.text(format_args!(
                                    "RSS: {:.1} MB  •  {}: {:.1} ms  •  DB: {:.0} µs  •  FTS5: {:.0} µs",
                                    engine.perf.rss_mb,
                                    bi(lang, "Khởi động", "Startup"),
                                    engine.perf.startup_ms,
                                    engine.perf.db_query_us,
                                    engine.perf.search_us
                                ));
                                ui.row().gap(8).items_center().children(|ui| {
                                    if ui
                                        .button(engine.i18n.t(lang, "SETTINGS_RUN_BENCHMARK"))
                                        .icon(IconName::Rocket)
                                        .primary()
                                        .disabled(self.benchmark_running)
                                        .clicked()
                                    {
                                        self.benchmark_running = true;
                                        actions.push(ModalAction::RunBenchmark);
                                    }
                                    if self.benchmark_running {
                                        ui.spinner();
                                        ui.text(bi(lang, "Đang chạy ở nền...", "Running asynchronously..."))
                                            .text_sm()
                                            .muted();
                                    }
                                });
                                if let Some(b) = &self.last_benchmark {
                                    ui.card().w_fill().p(10).gap(4).children(|ui| {
                                        ui.text(format_args!(
                                            "{}: {} verified",
                                            bi(lang, "89 bảng SQLite", "89 SQLite tables"),
                                            b.sqlite_89_tables_verified
                                        ))
                                        .text_sm();
                                        ui.text(format_args!(
                                            "{}: {:.1} ms ({:.0} msg/s)",
                                            bi(lang, "5,000 tin AES+FTS5", "5,000 msgs AES+FTS5"),
                                            b.batch_insert_5000_msgs_ms,
                                            b.insert_msgs_per_sec
                                        ))
                                        .text_sm();
                                        ui.text(format_args!(
                                            "{}: {:.0} µs",
                                            bi(lang, "FTS5 tiếng Việt", "Vietnamese FTS5"),
                                            b.vietnamese_fts5_search_us
                                        ))
                                        .text_sm();
                                        ui.text(format_args!(
                                            "1,000x ParamsEncryptor: {:.2} ms  |  500x Signal E2EE: {:.2} ms",
                                            b.params_encryptor_1000_ops_ms, b.signal_e2ee_500_msgs_ms
                                        ))
                                        .text_sm();
                                    });
                                }
                            }
                        });

                        if let Some(n) = &self.settings_notice {
                            ui.text(n).text_sm().muted();
                        }
                        if changed {
                            let _ = engine.save_settings();
                        }
                    });
                });

                ui.row().w_fill().justify_end().children(|ui| {
                    if ui.button(engine.i18n.t(lang, "CLOSE")).outline().clicked() {
                        close_now = true;
                    }
                });
            });

        if close_now {
            ui.close_dialog("settings");
        }
    }

    fn show_create_group_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        engine: &mut ZaloEngine,
        actions: &mut Vec<ModalAction>,
    ) {
        let lang = engine.settings.language;
        let mut close_now = false;
        ui.dialog("create_group")
            .title(engine.i18n.t(lang, "CREATE_GROUP"))
            .children(|ui| {
                ui.column().w_fill().gap(10).children(|ui| {
                    ui.text_input(&mut self.group_name)
                        .placeholder(engine.i18n.t(lang, "CREATE_GROUP_PLACEHOLDER"))
                        .autofocus();
                    ui.text(format!("{}:", engine.i18n.t(lang, "SELECT_MEMBERS")))
                        .text_sm()
                        .muted();
                    ui.scroll().w_fill().h(170).children(|ui| {
                        ui.column().w_fill().gap(4).children(|ui| {
                            for f in &engine.friends {
                                let mut checked = self.selected_members.contains(&f.user_id);
                                if ui.checkbox(&mut checked, f.effective_name()).changed() {
                                    if checked {
                                        self.selected_members.insert(f.user_id.clone());
                                    } else {
                                        self.selected_members.remove(&f.user_id);
                                    }
                                }
                            }
                        });
                    });
                    ui.row().w_fill().gap(8).justify_end().children(|ui| {
                        if ui.button(engine.i18n.t(lang, "CANCEL")).outline().clicked() {
                            close_now = true;
                        }
                        if ui
                            .button(engine.i18n.t(lang, "CREATE_GROUP"))
                            .icon(IconName::Users)
                            .primary()
                            .disabled(self.group_name.trim().is_empty())
                            .clicked()
                        {
                            let members: Vec<String> =
                                self.selected_members.iter().cloned().collect();
                            actions.push(ModalAction::CreateGroup {
                                name: self.group_name.trim().to_string(),
                                members,
                            });
                            self.group_name.clear();
                            self.selected_members.clear();
                            close_now = true;
                        }
                    });
                });
            });
        if close_now {
            ui.close_dialog("create_group");
        }
    }

    fn show_create_poll_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        engine: &mut ZaloEngine,
        actions: &mut Vec<ModalAction>,
    ) {
        let lang = engine.settings.language;
        let mut close_now = false;
        ui.dialog("create_poll")
            .title(engine.i18n.t(lang, "CREATE_POLL"))
            .children(|ui| {
                ui.column().w_fill().gap(8).children(|ui| {
                    ui.text_input(&mut self.poll_question)
                        .placeholder(engine.i18n.t(lang, "POLL_QUESTION_PLACEHOLDER"))
                        .autofocus();
                    for (i, opt) in self.poll_options.iter_mut().enumerate() {
                        ui.key(i, |ui| {
                            ui.text_input(opt).placeholder(format!(
                                "{} {}",
                                bi(lang, "Phương án", "Option"),
                                i + 1
                            ));
                        });
                    }
                    if ui
                        .button(engine.i18n.t(lang, "POLL_ADD_OPTION"))
                        .icon(IconName::Plus)
                        .small()
                        .outline()
                        .clicked()
                        && self.poll_options.len() < 8
                    {
                        self.poll_options.push(String::new());
                    }
                    ui.checkbox(
                        &mut self.poll_multi,
                        engine.i18n.t(lang, "POLL_MULTI_CHOICE"),
                    );
                    ui.checkbox(&mut self.poll_anon, engine.i18n.t(lang, "POLL_ANONYMOUS"));
                    ui.row().w_fill().gap(8).justify_end().children(|ui| {
                        if ui.button(engine.i18n.t(lang, "CANCEL")).outline().clicked() {
                            close_now = true;
                        }
                        if ui
                            .button(engine.i18n.t(lang, "CREATE_POLL"))
                            .primary()
                            .disabled(self.poll_question.trim().is_empty())
                            .clicked()
                        {
                            if let Some(cid) = engine.active_conv_id.clone() {
                                actions.push(ModalAction::CreatePoll {
                                    conv_id: cid,
                                    question: self.poll_question.trim().to_string(),
                                    options: self.poll_options.clone(),
                                    allow_multi: self.poll_multi,
                                    anonymous: self.poll_anon,
                                });
                            }
                            self.poll_question.clear();
                            self.poll_options = vec!["".into(), "".into(), "".into()];
                            close_now = true;
                        }
                    });
                });
            });
        if close_now {
            ui.close_dialog("create_poll");
        }
    }

    fn show_create_todo_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        engine: &mut ZaloEngine,
        actions: &mut Vec<ModalAction>,
    ) {
        let lang = engine.settings.language;
        let is_edit = self.todo_edit_id.is_some();
        let title = if is_edit {
            bi(lang, "Chỉnh sửa công việc To-Do", "Edit To-Do Task")
        } else {
            engine.i18n.t(lang, "CREATE_TODO")
        };
        let mut close_now = false;

        ui.dialog("create_todo").title(title).children(|ui| {
            ui.column().w_fill().gap(10).children(|ui| {
                ui.text_input(&mut self.todo_title)
                    .placeholder(engine.i18n.t(lang, "TODO_TITLE_PLACEHOLDER"))
                    .autofocus();
                ui.textarea(&mut self.todo_desc)
                    .placeholder(engine.i18n.t(lang, "TODO_DESC_PLACEHOLDER"))
                    .multiline(3);

                ui.row().w_fill().gap(6).items_center().children(|ui| {
                    ui.text(bi(lang, "Độ ưu tiên:", "Priority:")).text_sm().muted();
                    ui.tabs(
                        &mut self.todo_priority,
                        &[
                            (0u8, bi(lang, "Thấp", "Low")),
                            (1u8, bi(lang, "Thường", "Normal")),
                            (2u8, bi(lang, "Cao", "High")),
                        ],
                    );
                });

                ui.row().w_fill().gap(6).items_center().flex_wrap().children(|ui| {
                    ui.text(bi(lang, "Hạn chót:", "Due:")).text_sm().muted();
                    let presets = [
                        (0u8, bi(lang, "Không", "None")),
                        (1u8, "+1h"),
                        (2u8, bi(lang, "Hôm nay", "Today")),
                        (3u8, bi(lang, "Ngày mai", "Tomorrow")),
                        (4u8, "+7d"),
                    ];
                    for (code, label) in presets {
                        let btn = ui.button(label).small();
                        let hit = if self.todo_due_preset == code {
                            btn.primary().clicked()
                        } else {
                            btn.outline().clicked()
                        };
                        if hit {
                            self.todo_due_preset = code;
                        }
                    }
                });

                ui.text(bi(lang, "Người thực hiện:", "Assignees:"))
                    .text_sm()
                    .muted();
                let my_uid = engine
                    .session
                    .as_ref()
                    .map(|s| s.uid.clone())
                    .unwrap_or_else(|| "me".into());
                let my_name = engine
                    .session
                    .as_ref()
                    .map(|s| s.profile.display_name.clone())
                    .unwrap_or_else(|| bi(lang, "Tôi", "Me").into());
                ui.scroll().w_fill().max_h(100).children(|ui| {
                    ui.flow().w_fill().gap(4).children(|ui| {
                        let me_sel = self.todo_assignees.contains(&my_uid);
                        let b = ui
                            .button(format!("{} ({})", my_name, bi(lang, "Tôi", "Me")))
                            .small();
                        let hit = if me_sel {
                            b.primary().clicked()
                        } else {
                            b.outline().clicked()
                        };
                        if hit {
                            if me_sel {
                                self.todo_assignees.remove(&my_uid);
                            } else {
                                self.todo_assignees.insert(my_uid.clone());
                            }
                        }

                        for f in engine
                            .friends
                            .iter()
                            .filter(|f| !engine.friend_meta.get(&f.user_id).is_some_and(|m| m.is_oa))
                        {
                            let sel = self.todo_assignees.contains(&f.user_id);
                            let b = ui.button(f.effective_name()).small();
                            let hit = if sel {
                                b.primary().clicked()
                            } else {
                                b.outline().clicked()
                            };
                            if hit {
                                if sel {
                                    self.todo_assignees.remove(&f.user_id);
                                } else {
                                    self.todo_assignees.insert(f.user_id.clone());
                                }
                            }
                        }
                    });
                });

                ui.row().w_fill().gap(8).justify_end().children(|ui| {
                    if ui.button(engine.i18n.t(lang, "CANCEL")).outline().clicked() {
                        close_now = true;
                    }
                    if ui
                        .button(if is_edit {
                            engine.i18n.t(lang, "SAVE")
                        } else {
                            bi(lang, "Lưu To-Do", "Save To-Do")
                        })
                        .icon(IconName::SquareCheck)
                        .primary()
                        .disabled(self.todo_title.trim().is_empty())
                        .clicked()
                    {
                        let due_ms = compute_due_preset(self.todo_due_preset);
                        let assignees: Vec<String> =
                            self.todo_assignees.iter().cloned().collect();
                        actions.push(ModalAction::SaveTodo {
                            edit_id: self.todo_edit_id.take(),
                            title: self.todo_title.trim().to_string(),
                            description: self.todo_desc.trim().to_string(),
                            assignee_ids: assignees,
                            due_ms,
                            priority: self.todo_priority,
                            conv_id: engine.active_conv_id.clone(),
                        });
                        self.todo_title.clear();
                        self.todo_desc.clear();
                        close_now = true;
                    }
                });
            });
        });
        if close_now {
            ui.close_dialog("create_todo");
        }
    }

    fn show_e2ee_dialog(&mut self, ui: &mut Ui<'_>, engine: &ZaloEngine, colors: &ZaloColors) {
        let Some(conv_id) = self.e2ee_modal_conv.clone() else {
            return;
        };
        let lang = engine.settings.language;
        let state = engine.e2ee_state_for(&conv_id);
        let mut close_now = false;
        ui.dialog("e2ee_verify")
            .title(engine.i18n.t(lang, "E2EE_VERIFY_TITLE"))
            .children(|ui| {
                ui.column().w_fill().gap(10).children(|ui| {
                    ui.text(bi(
                        lang,
                        "Hội thoại được bảo vệ bởi Signal Protocol v3 (X3DH + Double Ratchet + AES-256-CBC + HMAC-SHA256).",
                        "Conversation is protected by Signal Protocol v3 (X3DH + Double Ratchet + AES-256-CBC + HMAC-SHA256).",
                    ))
                    .text_sm()
                    .muted();

                    match state {
                        E2eeConvState::PendingHandshake => {
                            ui.badge(bi(
                                lang,
                                "Đang chờ trao đổi PreKeyBundle với thiết bị đối phương...",
                                "Awaiting PreKeyBundle handshake with peer device...",
                            ))
                            .warning();
                        }
                        E2eeConvState::Established => {
                            ui.badge(bi(
                                lang,
                                "Phiên Signal E2EE đã thiết lập (Zero plaintext)",
                                "Signal E2EE session established (Zero plaintext)",
                            ))
                            .success();
                        }
                        E2eeConvState::Disabled => {}
                    }

                    if let Some(sn) = engine.safety_number_for_conv(&conv_id) {
                        ui.card().w_fill().p(12).gap(6).children(|ui| {
                            ui.text(format!(
                                "{}:",
                                engine.i18n.t(lang, "E2EE_SAFETY_NUMBER")
                            ))
                            .font_semibold()
                            .text_sm();
                            ui.text(&sn).mono().text_color(colors.e2ee);
                        });
                        ui.row().w_fill().gap(8).justify_end().children(|ui| {
                            if ui
                                .button(engine.i18n.t(lang, "COPY"))
                                .icon(IconName::Copy)
                                .outline()
                                .clicked()
                            {
                                ui.copy_text(&sn);
                                ui.toast(bi(
                                    lang,
                                    "Đã sao chép mã an toàn 60 chữ số!",
                                    "Copied 60-digit safety number!",
                                ))
                                .success();
                            }
                            if ui.button(engine.i18n.t(lang, "CLOSE")).primary().clicked() {
                                close_now = true;
                            }
                        });
                    } else {
                        ui.text(bi(
                            lang,
                            "Chưa thiết lập khóa E2EE với hội thoại này.",
                            "No E2EE key established for this conversation yet.",
                        ))
                        .muted();
                        if ui.button(engine.i18n.t(lang, "CLOSE")).outline().clicked() {
                            close_now = true;
                        }
                    }
                });
            });
        if close_now {
            ui.close_dialog("e2ee_verify");
            self.e2ee_modal_conv = None;
        }
    }

    fn show_forward_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        engine: &mut ZaloEngine,
        actions: &mut Vec<ModalAction>,
    ) {
        let Some(msg) = self.forward_msg.clone() else {
            return;
        };
        let lang = engine.settings.language;
        let mut close_now = false;
        ui.dialog("forward_msg")
            .title(bi(lang, "Chuyển tiếp tin nhắn", "Forward Message"))
            .children(|ui| {
                ui.column().w_fill().gap(8).children(|ui| {
                    ui.card().w_fill().p(8).children(|ui| {
                        let preview = if msg.content.is_empty() {
                            msg.attachment
                                .as_ref()
                                .map(|a| format!("[{}] {}", a.mime_type, a.name))
                                .unwrap_or_else(|| "[Media]".into())
                        } else {
                            truncate_str(&msg.content, 120)
                        };
                        ui.text(preview).text_sm().italic();
                    });

                    ui.text_input(&mut self.forward_search)
                        .placeholder(bi(lang, "Tìm người nhận hoặc nhóm...", "Search recipient or group..."))
                        .icon(IconName::Search)
                        .small()
                        .w_fill();

                    let needle = zalo_storage::fold_vietnamese(&self.forward_search);
                    let convs: Vec<(String, String)> = engine
                        .conversations
                        .iter()
                        .filter(|c| {
                            needle.is_empty()
                                || zalo_storage::fold_vietnamese(&c.title).contains(&needle)
                        })
                        .map(|c| (c.id.clone(), c.title.clone()))
                        .collect();

                    ui.scroll().w_fill().h(180).children(|ui| {
                        ui.column().w_fill().gap(4).children(|ui| {
                            for (cid, title) in convs {
                                ui.key(&cid, |ui| {
                                    let mut checked = self.forward_targets.contains(&cid);
                                    if ui.checkbox(&mut checked, &title).changed() {
                                        if checked {
                                            self.forward_targets.insert(cid.clone());
                                        } else {
                                            self.forward_targets.remove(&cid);
                                        }
                                    }
                                });
                            }
                        });
                    });

                    ui.row().w_fill().gap(8).justify_end().children(|ui| {
                        if ui.button(engine.i18n.t(lang, "CANCEL")).outline().clicked() {
                            close_now = true;
                        }
                        if ui
                            .button(format!(
                                "{} ({})",
                                engine.i18n.t(lang, "FORWARD"),
                                self.forward_targets.len()
                            ))
                            .icon(IconName::Send)
                            .primary()
                            .disabled(self.forward_targets.is_empty())
                            .clicked()
                        {
                            let targets: Vec<String> =
                                self.forward_targets.iter().cloned().collect();
                            actions.push(ModalAction::ForwardMessage {
                                msg: msg.clone(),
                                target_conv_ids: targets,
                            });
                            self.forward_targets.clear();
                            close_now = true;
                        }
                    });
                });
            });
        if close_now {
            ui.close_dialog("forward_msg");
            self.forward_msg = None;
        }
    }

    fn show_profile_account_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        engine: &ZaloEngine,
        colors: &ZaloColors,
        profile_avatar: Option<&Bitmap>,
        actions: &mut Vec<ModalAction>,
    ) {
        let lang = engine.settings.language;
        let mut close_now = false;
        let Some(sess) = engine.session.as_ref() else {
            return;
        };
        let my_uid = sess.uid.clone();
        let my_name = sess.profile.display_name.clone();
        let my_phone = sess.profile.phone.clone();
        let my_domain = sess.domain.clone();
        let accounts = engine.list_accounts();

        ui.dialog("profile_account")
            .title(bi(lang, "Hồ sơ & Tài khoản Zalo", "Profile & Accounts"))
            .children(|ui| {
                ui.column().w_fill().gap(10).children(|ui| {
                    ui.row().w_fill().gap(12).items_center().children(|ui| {
                        zalo_avatar_with_bitmap(
                            ui,
                            &my_uid,
                            &my_name,
                            52.0,
                            true,
                            false,
                            profile_avatar,
                            colors,
                        );
                        ui.column().w_fill().gap(2).children(|ui| {
                            ui.text(&my_name).font_bold().text_size(16.0);
                            ui.text(format_args!("UID: {my_uid} • {my_domain}"))
                                .text_sm()
                                .muted();
                            if !my_phone.is_empty() {
                                ui.text(&my_phone).text_sm().muted();
                            }
                        });
                    });

                    ui.separator();
                    ui.text(bi(lang, "Tên hiển thị:", "Display name:")).text_sm().muted();
                    ui.text_input(&mut self.profile_name_edit).small().w_fill();
                    ui.text(bi(lang, "Lời giới thiệu / Trạng thái:", "Bio / Status:"))
                        .text_sm()
                        .muted();
                    ui.text_input(&mut self.profile_status_edit).small().w_fill();

                    ui.row().w_fill().justify_end().children(|ui| {
                        if ui
                            .button(bi(lang, "Cập nhật hồ sơ", "Save Profile"))
                            .icon(IconName::Check)
                            .primary()
                            .small()
                            .disabled(self.profile_name_edit.trim().is_empty())
                            .clicked()
                        {
                            actions.push(ModalAction::UpdateProfile {
                                display_name: self.profile_name_edit.trim().to_string(),
                                status_text: self.profile_status_edit.trim().to_string(),
                            });
                            close_now = true;
                        }
                    });

                    ui.separator();
                    ui.text(bi(lang, "Chuyển đổi tài khoản đã lưu:", "Saved Accounts:"))
                        .font_semibold()
                        .text_sm();
                    for acc in &accounts {
                        let is_curr = acc.uid == my_uid;
                        ui.key(&acc.uid, |ui| {
                            ui.row().w_fill().gap(8).items_center().children(|ui| {
                                ui.text(&acc.display_name).font_semibold().text_sm().w_fill();
                                ui.text(if acc.is_demo { "Demo" } else { &acc.domain })
                                    .text_size(11.0)
                                    .muted();
                                if is_curr {
                                    ui.badge(bi(lang, "Hiện tại", "Active")).success();
                                } else if ui
                                    .button(bi(lang, "Chuyển", "Switch"))
                                    .small()
                                    .outline()
                                    .clicked()
                                {
                                    actions.push(ModalAction::SwitchAccount(acc.uid.clone()));
                                    close_now = true;
                                }
                            });
                        });
                    }

                    ui.row().w_fill().gap(8).justify_between().children(|ui| {
                        if ui
                            .button(engine.i18n.t(lang, "LOGOUT"))
                            .icon(IconName::LogOut)
                            .danger()
                            .outline()
                            .clicked()
                        {
                            actions.push(ModalAction::Logout);
                            close_now = true;
                        }
                        if ui.button(engine.i18n.t(lang, "CLOSE")).outline().clicked() {
                            close_now = true;
                        }
                    });
                });
            });
        if close_now {
            ui.close_dialog("profile_account");
        }
    }

    fn show_label_manager_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        engine: &ZaloEngine,
        actions: &mut Vec<ModalAction>,
    ) {
        let lang = engine.settings.language;
        let mut close_now = false;
        let labels = engine.labels.clone();

        ui.dialog("manage_labels")
            .title(bi(lang, "Quản lý Thẻ phân loại", "Manage Labels"))
            .children(|ui| {
                ui.column().w_fill().gap(10).children(|ui| {
                    ui.scroll().w_fill().max_h(160).children(|ui| {
                        ui.column().w_fill().gap(6).children(|ui| {
                            for lbl in &labels {
                                ui.key(lbl.id, |ui| {
                                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                                        ui.row()
                                            .size(14, 14)
                                            .rounded_full()
                                            .bg(color_from_rgb(lbl.color_rgb));
                                        ui.text(&lbl.name).w_fill();
                                        if ui
                                            .button(bi(lang, "Sửa", "Edit"))
                                            .icon(IconName::Edit)
                                            .small()
                                            .ghost()
                                            .clicked()
                                        {
                                            self.label_edit_id = Some(lbl.id);
                                            self.label_name_input = lbl.name.clone();
                                            self.label_color_rgb = lbl.color_rgb;
                                        }
                                        if ui
                                            .button(engine.i18n.t(lang, "DELETE"))
                                            .icon(IconName::Trash)
                                            .icon_only()
                                            .small()
                                            .ghost()
                                            .clicked()
                                        {
                                            actions.push(ModalAction::DeleteLabel(lbl.id));
                                        }
                                    });
                                });
                            }
                        });
                    });

                    ui.separator();
                    ui.text(if self.label_edit_id.is_some() {
                        bi(lang, "Chỉnh sửa thẻ:", "Edit label:")
                    } else {
                        bi(lang, "Tạo thẻ mới:", "Create new label:")
                    })
                    .font_semibold()
                    .text_sm();

                    ui.text_input(&mut self.label_name_input)
                        .placeholder(bi(lang, "Tên thẻ phân loại...", "Label name..."))
                        .small()
                        .w_fill();

                    ui.row().gap(6).items_center().children(|ui| {
                        for rgb in LABEL_SWATCHES {
                            let selected = self.label_color_rgb == rgb;
                            let (_, r) = ui
                                .row()
                                .size(22, 22)
                                .rounded_full()
                                .bg(color_from_rgb(rgb))
                                .border(
                                    if selected { 2 } else { 1 },
                                    if selected {
                                        cpui::Color::hex(0x0068FF)
                                    } else {
                                        cpui::Color::hex(0xFFFFFF)
                                    },
                                )
                                .children_with_response(|_| {});
                            if r.clicked() {
                                self.label_color_rgb = rgb;
                            }
                        }
                    });

                    ui.row().w_fill().gap(8).justify_end().children(|ui| {
                        if self.label_edit_id.is_some()
                            && ui.button(engine.i18n.t(lang, "CANCEL")).small().outline().clicked()
                        {
                            self.label_edit_id = None;
                            self.label_name_input.clear();
                        }
                        if ui
                            .button(if self.label_edit_id.is_some() {
                                engine.i18n.t(lang, "SAVE")
                            } else {
                                bi(lang, "Thêm thẻ", "Add Label")
                            })
                            .icon(IconName::Plus)
                            .primary()
                            .small()
                            .disabled(self.label_name_input.trim().is_empty())
                            .clicked()
                        {
                            let name = self.label_name_input.trim().to_string();
                            let color_rgb = self.label_color_rgb;
                            if let Some(eid) = self.label_edit_id.take() {
                                actions.push(ModalAction::UpdateLabel {
                                    id: eid,
                                    name,
                                    color_rgb,
                                });
                            } else {
                                actions.push(ModalAction::CreateLabel { name, color_rgb });
                            }
                            self.label_name_input.clear();
                        }
                        if ui.button(engine.i18n.t(lang, "CLOSE")).outline().small().clicked() {
                            close_now = true;
                        }
                    });
                });
            });
        if close_now {
            ui.close_dialog("manage_labels");
        }
    }

    fn show_hidden_pin_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        engine: &ZaloEngine,
        actions: &mut Vec<ModalAction>,
    ) {
        let Some(mode) = self.hidden_pin_mode.clone() else {
            return;
        };
        let lang = engine.settings.language;
        let mut close_now = false;
        let title = match &mode {
            HiddenPinMode::SetPin => bi(lang, "Đặt mã PIN Trò chuyện ẩn", "Set Hidden Chat PIN"),
            HiddenPinMode::HideConv(_) => {
                bi(lang, "Ẩn cuộc trò chuyện bằng PIN", "Hide Conversation with PIN")
            }
            HiddenPinMode::UnlockHidden => {
                bi(lang, "Mở khóa Trò chuyện ẩn", "Unlock Hidden Chats")
            }
        };

        ui.dialog("hidden_pin").title(title).children(|ui| {
            ui.column().w_fill().gap(10).children(|ui| {
                ui.text(bi(
                    lang,
                    "Nhập mã PIN (tối thiểu 4 ký tự):",
                    "Enter PIN (at least 4 characters):",
                ))
                .text_sm()
                .muted();
                let sub = ui
                    .text_input(&mut self.hidden_pin_input)
                    .placeholder("••••")
                    .password()
                    .revealable()
                    .autofocus()
                    .submitted();
                if let Some(err) = &self.hidden_pin_error {
                    ui.text(err).text_sm();
                }
                ui.row().w_fill().gap(8).justify_end().children(|ui| {
                    if ui.button(engine.i18n.t(lang, "CANCEL")).outline().clicked() {
                        close_now = true;
                    }
                    let clicked = ui
                        .button(engine.i18n.t(lang, "CONFIRM"))
                        .icon(IconName::Lock)
                        .primary()
                        .disabled(self.hidden_pin_input.trim().len() < 4)
                        .clicked();
                    if (sub && self.hidden_pin_input.trim().len() >= 4) || clicked {
                        actions.push(ModalAction::HiddenPinSubmit {
                            mode: mode.clone(),
                            pin: self.hidden_pin_input.trim().to_string(),
                        });
                        self.hidden_pin_input.clear();
                    }
                });
            });
        });

        if close_now {
            ui.close_dialog("hidden_pin");
            self.hidden_pin_mode = None;
        }
    }

    fn show_starred_messages_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        engine: &mut ZaloEngine,
        colors: &ZaloColors,
        actions: &mut Vec<ModalAction>,
    ) {
        let lang = engine.settings.language;
        let mut close_now = false;
        let mut unstar_req: Option<(String, String)> = None;

        ui.dialog("starred_msgs")
            .title(bi(lang, "Tin nhắn đã đánh dấu sao", "Starred Messages"))
            .children(|ui| {
                let starred = engine.list_starred_messages();
                ui.column().w_fill().gap(8).children(|ui| {
                    if starred.is_empty() {
                        ui.text(bi(
                            lang,
                            "Chưa có tin nhắn nào được đánh dấu sao.",
                            "No starred messages yet.",
                        ))
                        .muted();
                    } else {
                        ui.scroll().w_fill().h(300).children(|ui| {
                            ui.column().w_fill().gap(6).children(|ui| {
                                for m in &starred {
                                    ui.key(&m.msg_id, |ui| {
                                        ui.card().w_fill().p(8).gap(4).children(|ui| {
                                            ui.row().w_fill().gap(6).items_center().children(|ui| {
                                                ui.icon(IconName::Star).size(13).text_color(colors.star);
                                                ui.text(&m.sender_name).font_semibold().text_sm();
                                                ui.spacer();
                                                ui.text(format_full_time(m.timestamp_ms))
                                                    .text_size(11.0)
                                                    .muted();
                                            });
                                            ui.text(truncate_str(&m.content, 120)).text_sm();
                                            ui.row().w_fill().gap(6).justify_end().children(|ui| {
                                                if ui
                                                    .button(bi(lang, "Đi tới", "Jump"))
                                                    .icon(IconName::ArrowUpRight)
                                                    .small()
                                                    .outline()
                                                    .clicked()
                                                {
                                                    actions.push(ModalAction::JumpToMessage {
                                                        conv_id: m.conv_id.clone(),
                                                        msg_id: m.msg_id.clone(),
                                                    });
                                                    close_now = true;
                                                }
                                                if ui
                                                    .button(engine.i18n.t(lang, "UNSTAR"))
                                                    .icon(IconName::Close)
                                                    .small()
                                                    .ghost()
                                                    .clicked()
                                                {
                                                    unstar_req =
                                                        Some((m.conv_id.clone(), m.msg_id.clone()));
                                                }
                                            });
                                        });
                                    });
                                }
                            });
                        });
                    }
                    ui.row().w_fill().justify_end().children(|ui| {
                        if ui.button(engine.i18n.t(lang, "CLOSE")).outline().clicked() {
                            close_now = true;
                        }
                    });
                });
            });

        if let Some((cid, mid)) = unstar_req {
            engine.toggle_star_message(&cid, &mid);
        }
        if close_now {
            ui.close_dialog("starred_msgs");
        }
    }

    fn show_add_friend_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        engine: &ZaloEngine,
        colors: &ZaloColors,
        candidate_avatar: Option<&Bitmap>,
        actions: &mut Vec<ModalAction>,
    ) {
        let lang = engine.settings.language;
        let mut close_now = false;

        ui.dialog("add_friend")
            .title(engine.i18n.t(lang, "CONTACTS_ADD_FRIEND"))
            .children(|ui| {
                ui.column().w_fill().gap(10).children(|ui| {
                    ui.row().w_fill().gap(6).items_center().children(|ui| {
                        let sub = ui
                            .text_input(&mut self.add_friend_query)
                            .placeholder(bi(
                                lang,
                                "Nhập số điện thoại hoặc username Zalo...",
                                "Enter phone number or Zalo username...",
                            ))
                            .icon(IconName::Search)
                            .small()
                            .w_fill()
                            .submitted();
                        let hit = ui
                            .button(bi(lang, "Tìm", "Search"))
                            .icon(IconName::Search)
                            .small()
                            .primary()
                            .disabled(self.add_friend_query.trim().is_empty() || self.add_friend_searching)
                            .clicked();
                        if (sub && !self.add_friend_query.trim().is_empty()) || hit {
                            self.add_friend_searching = true;
                            self.add_friend_notice = None;
                            actions.push(ModalAction::SearchUserToAdd(
                                self.add_friend_query.trim().to_string(),
                            ));
                        }
                    });

                    if self.add_friend_searching {
                        ui.row().gap(6).items_center().children(|ui| {
                            ui.spinner();
                            ui.text(bi(lang, "Đang tìm người dùng Zalo...", "Searching Zalo user..."))
                                .text_sm()
                                .muted();
                        });
                    }

                    if let Some(notice) = &self.add_friend_notice {
                        ui.text(notice).text_sm().muted();
                    }

                    if let Some(cand) = self.add_friend_result.clone() {
                        ui.card().w_fill().p(10).gap(8).children(|ui| {
                            ui.row().w_fill().gap(10).items_center().children(|ui| {
                                zalo_avatar_with_bitmap(
                                    ui,
                                    &cand.user_id,
                                    &cand.display_name,
                                    40.0,
                                    false,
                                    false,
                                    candidate_avatar,
                                    colors,
                                );
                                ui.column().w_fill().gap(2).children(|ui| {
                                    ui.text(&cand.display_name).font_semibold();
                                    if !cand.phone.is_empty() {
                                        ui.text(&cand.phone).text_sm().muted();
                                    }
                                });
                            });
                            ui.text_input(&mut self.add_friend_intro)
                                .placeholder(bi(lang, "Lời chào kết bạn...", "Greeting message..."))
                                .small()
                                .w_fill();
                            if ui
                                .button(bi(lang, "Gửi lời mời kết bạn", "Send Friend Request"))
                                .icon(IconName::UserPlus)
                                .primary()
                                .w_fill()
                                .clicked()
                            {
                                actions.push(ModalAction::SendFriendRequest {
                                    user_id: cand.user_id,
                                    display_name: cand.display_name,
                                    phone: cand.phone,
                                    message: self.add_friend_intro.trim().to_string(),
                                });
                                self.add_friend_result = None;
                                close_now = true;
                            }
                        });
                    }

                    ui.row().w_fill().justify_end().children(|ui| {
                        if ui.button(engine.i18n.t(lang, "CLOSE")).outline().clicked() {
                            close_now = true;
                        }
                    });
                });
            });
        if close_now {
            ui.close_dialog("add_friend");
        }
    }

    fn show_rename_alias_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        engine: &ZaloEngine,
        actions: &mut Vec<ModalAction>,
    ) {
        let Some(uid) = self.alias_target_uid.clone() else {
            return;
        };
        let lang = engine.settings.language;
        let mut close_now = false;
        ui.dialog("rename_alias")
            .title(bi(lang, "Đổi tên gợi nhớ", "Set Friend Alias"))
            .children(|ui| {
                ui.column().w_fill().gap(10).children(|ui| {
                    ui.text(format!(
                        "{}: {}",
                        bi(lang, "Tên gốc", "Original name"),
                        self.alias_target_name
                    ))
                    .text_sm()
                    .muted();
                    ui.text_input(&mut self.alias_input)
                        .placeholder(bi(
                            lang,
                            "Nhập tên gợi nhớ (để trống để xóa)...",
                            "Enter alias (leave blank to clear)...",
                        ))
                        .autofocus();
                    ui.row().w_fill().gap(8).justify_end().children(|ui| {
                        if ui.button(engine.i18n.t(lang, "CANCEL")).outline().clicked() {
                            close_now = true;
                        }
                        if ui.button(engine.i18n.t(lang, "SAVE")).primary().clicked() {
                            let clean = self.alias_input.trim().to_string();
                            actions.push(ModalAction::UpdateFriendAlias {
                                user_id: uid.clone(),
                                alias: if clean.is_empty() { None } else { Some(clean) },
                            });
                            close_now = true;
                        }
                    });
                });
            });
        if close_now {
            ui.close_dialog("rename_alias");
            self.alias_target_uid = None;
        }
    }

    fn show_poll_voters_dialog(&mut self, ui: &mut Ui<'_>, engine: &ZaloEngine) {
        let Some(poll) = self.voters_poll.clone() else {
            return;
        };
        let lang = engine.settings.language;
        let mut close_now = false;
        ui.dialog("poll_voters")
            .title(bi(lang, "Danh sách bình chọn", "Poll Voters"))
            .children(|ui| {
                ui.column().w_fill().gap(8).children(|ui| {
                    ui.text(&poll.question).font_semibold();
                    if poll.anonymous {
                        ui.text(bi(
                            lang,
                            "Đây là bình chọn ẩn danh — danh tính người bỏ phiếu được ẩn.",
                            "This is an anonymous poll — voter identities are hidden.",
                        ))
                        .text_sm()
                        .muted();
                    }
                    let rows = engine.poll_voters_display(&poll);
                    ui.scroll().w_fill().max_h(220).children(|ui| {
                        ui.column().w_fill().gap(6).children(|ui| {
                            for (idx, (opt_text, voters)) in rows.iter().enumerate() {
                                ui.key(idx, |ui| {
                                    ui.card().w_fill().p(8).gap(4).children(|ui| {
                                        let cnt = poll
                                            .options
                                            .get(idx)
                                            .map(|o| o.voter_ids.len())
                                            .unwrap_or(voters.len());
                                        ui.text(format!("{opt_text} ({cnt})")).font_semibold().text_sm();
                                        if !poll.anonymous {
                                            if voters.is_empty() {
                                                ui.text(bi(lang, "Chưa có ai chọn", "No votes yet"))
                                                    .text_size(12.0)
                                                    .muted();
                                            } else {
                                                ui.text(voters.join(", ")).text_size(12.0).muted();
                                            }
                                        }
                                    });
                                });
                            }
                        });
                    });
                    ui.row().w_fill().justify_end().children(|ui| {
                        if ui.button(engine.i18n.t(lang, "CLOSE")).outline().clicked() {
                            close_now = true;
                        }
                    });
                });
            });
        if close_now {
            ui.close_dialog("poll_voters");
            self.voters_poll = None;
        }
    }

    fn show_card_location_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        engine: &ZaloEngine,
        actions: &mut Vec<ModalAction>,
    ) {
        let lang = engine.settings.language;
        let mut close_now = false;
        let Some(conv_id) = engine.active_conv_id.clone() else {
            return;
        };

        ui.dialog("send_card_loc")
            .title(bi(lang, "Gửi Danh thiếp / Vị trí", "Send Contact Card / Location"))
            .children(|ui| {
                ui.column().w_fill().gap(10).children(|ui| {
                    ui.tabs(
                        &mut self.card_loc_tab,
                        &[
                            (CardLocTab::ContactCard, bi(lang, "Danh thiếp", "Contact Card")),
                            (CardLocTab::Location, bi(lang, "Vị trí", "Location")),
                        ],
                    );

                    match self.card_loc_tab {
                        CardLocTab::ContactCard => {
                            let friends = engine.friends.clone();
                            ui.scroll().w_fill().h(190).children(|ui| {
                                ui.column().w_fill().gap(4).children(|ui| {
                                    for f in friends {
                                        let uid_key = f.user_id.clone();
                                        let dname = f.effective_name().to_string();
                                        let phone_str = f.phone.clone();
                                        ui.key(&uid_key, |ui| {
                                            if ui
                                                .button(format!(
                                                    "{} {}",
                                                    dname,
                                                    if phone_str.is_empty() {
                                                        String::new()
                                                    } else {
                                                        format!("({phone_str})")
                                                    }
                                                ))
                                                .icon(IconName::User)
                                                .outline()
                                                .small()
                                                .w_fill()
                                                .clicked()
                                            {
                                                actions.push(ModalAction::SendContactCard {
                                                    conv_id: conv_id.clone(),
                                                    contact_uid: uid_key.clone(),
                                                    display_name: dname.clone(),
                                                    phone: phone_str.clone(),
                                                });
                                                close_now = true;
                                            }
                                        });
                                    }
                                });
                            });
                        }
                        CardLocTab::Location => {
                            ui.row().gap(6).children(|ui| {
                                if ui.button("TP.HCM").small().outline().clicked() {
                                    self.loc_lat_input = "10.776889".into();
                                    self.loc_lon_input = "106.700806".into();
                                    self.loc_label_input = "TP. Hồ Chí Minh".into();
                                }
                                if ui.button("Hà Nội").small().outline().clicked() {
                                    self.loc_lat_input = "21.028511".into();
                                    self.loc_lon_input = "105.804817".into();
                                    self.loc_label_input = "Hà Nội".into();
                                }
                                if ui.button("Đà Nẵng").small().outline().clicked() {
                                    self.loc_lat_input = "16.054407".into();
                                    self.loc_lon_input = "108.202167".into();
                                    self.loc_label_input = "Đà Nẵng".into();
                                }
                            });
                            ui.text_input(&mut self.loc_label_input)
                                .placeholder(bi(lang, "Tên địa điểm...", "Location label..."))
                                .small();
                            ui.row().gap(8).children(|ui| {
                                ui.text_input(&mut self.loc_lat_input)
                                    .placeholder("Latitude")
                                    .small()
                                    .w_fill();
                                ui.text_input(&mut self.loc_lon_input)
                                    .placeholder("Longitude")
                                    .small()
                                    .w_fill();
                            });
                            if ui
                                .button(bi(lang, "Gửi vị trí", "Send Location"))
                                .icon(IconName::MapPin)
                                .primary()
                                .w_fill()
                                .clicked()
                            {
                                let lat = self.loc_lat_input.trim().parse::<f64>().unwrap_or(10.776889);
                                let lon = self.loc_lon_input.trim().parse::<f64>().unwrap_or(106.700806);
                                actions.push(ModalAction::SendLocation {
                                    conv_id: conv_id.clone(),
                                    lat,
                                    lon,
                                    label: self.loc_label_input.trim().to_string(),
                                });
                                close_now = true;
                            }
                        }
                    }

                    ui.row().w_fill().justify_end().children(|ui| {
                        if ui.button(engine.i18n.t(lang, "CLOSE")).outline().clicked() {
                            close_now = true;
                        }
                    });
                });
            });
        if close_now {
            ui.close_dialog("send_card_loc");
        }
    }

    fn show_call_overlay(&mut self, ui: &mut Ui<'_>, engine: &mut ZaloEngine, colors: &ZaloColors) {
        let Some(call) = engine.call_engine.active.clone() else {
            return;
        };
        let lang = engine.settings.language;
        let elapsed = engine.call_engine.elapsed_secs();
        let backend = engine.call_engine.backend.clone();
        let dev_summary = format!(
            "Audio: {} | Mic: {} | Spk: {}",
            engine.call_engine.devices.backend,
            engine
                .call_engine
                .selected_mic
                .as_deref()
                .map(|s| truncate_str(s, 18))
                .unwrap_or_else(|| "default".into()),
            engine
                .call_engine
                .selected_speaker
                .as_deref()
                .map(|s| truncate_str(s, 18))
                .unwrap_or_else(|| "default".into()),
        );

        ui.overlay(Place::Center).children(|ui| {
            ui.column()
                .w(360)
                .p(18)
                .gap(10)
                .bg_surface()
                .bordered()
                .rounded_lg()
                .shadow_lg()
                .items_center()
                .children(|ui| {
                    zalo_avatar(ui, &call.conv_id, &call.peer_name, 56.0, true, false, colors);
                    ui.heading(&call.peer_name);
                    let status_str = match call.state {
                        CallState::OutgoingRinging => {
                            engine.i18n.t(lang, "CALL_OUTGOING").to_string()
                        }
                        CallState::IncomingRinging => match call.kind {
                            CallKind::Video | CallKind::GroupVideo => {
                                engine.i18n.t(lang, "CALL_INCOMING_VIDEO").to_string()
                            }
                            _ => engine.i18n.t(lang, "CALL_INCOMING_AUDIO").to_string(),
                        },
                        CallState::Connecting => bi(lang, "Đang kết nối...", "Connecting...").into(),
                        CallState::Active => {
                            format!(
                                "{:02}:{:02} — {} ({})",
                                elapsed / 60,
                                elapsed % 60,
                                engine.i18n.t(lang, "CALL_ACTIVE"),
                                if backend.gstreamer_webrtc_ready {
                                    "WebRTC"
                                } else if backend.pipewire_active {
                                    "PipeWire Signaling"
                                } else {
                                    "Signaling"
                                }
                            )
                        }
                        CallState::OnHold => engine.i18n.t(lang, "CALL_ON_HOLD").to_string(),
                        _ => format!("{:?}", call.state),
                    };
                    ui.text(status_str).text_sm().muted();
                    ui.text(dev_summary).text_size(11.0).muted();

                    if call.cam_enabled {
                        ui.badge(bi(lang, "Camera BẬT (VP9/H264)", "Camera ON (VP9/H264)"))
                            .success()
                            .icon(IconName::Video);
                    }
                    if call.screen_sharing {
                        ui.badge(bi(
                            lang,
                            "Đang chia sẻ màn hình Linux",
                            "Sharing Linux Screen",
                        ))
                        .primary()
                        .icon(IconName::Monitor);
                    }

                    ui.row().gap(6).flex_wrap().justify_center().children(|ui| {
                        if call.state == CallState::IncomingRinging {
                            if ui
                                .button(engine.i18n.t(lang, "CALL_ACCEPT"))
                                .icon(IconName::Phone)
                                .primary()
                                .small()
                                .clicked()
                            {
                                engine.call_engine.accept();
                            }
                            if ui
                                .button(engine.i18n.t(lang, "CALL_DECLINE"))
                                .icon(IconName::Close)
                                .danger()
                                .small()
                                .clicked()
                            {
                                engine.call_engine.decline();
                            }
                        } else {
                            if call.state == CallState::OutgoingRinging
                                && ui
                                    .button(bi(lang, "Kết nối", "Connect"))
                                    .icon(IconName::Phone)
                                    .primary()
                                    .small()
                                    .clicked()
                            {
                                engine.call_engine.accept();
                            }
                            if ui
                                .button(if call.mic_muted {
                                    engine.i18n.t(lang, "CALL_UNMUTE_MIC")
                                } else {
                                    engine.i18n.t(lang, "CALL_MUTE_MIC")
                                })
                                .icon(if call.mic_muted { IconName::MicOff } else { IconName::Mic })
                                .outline()
                                .small()
                                .clicked()
                            {
                                engine.call_engine.toggle_mic();
                            }
                            if ui
                                .button(engine.i18n.t(lang, "CALL_TOGGLE_CAM"))
                                .icon(IconName::Video)
                                .outline()
                                .small()
                                .clicked()
                            {
                                engine.call_engine.toggle_cam();
                            }
                            if ui
                                .button(engine.i18n.t(lang, "CALL_SCREENSHARE"))
                                .icon(IconName::Monitor)
                                .outline()
                                .small()
                                .clicked()
                            {
                                engine.call_engine.toggle_screenshare();
                            }
                            if matches!(call.state, CallState::Active | CallState::OnHold)
                                && ui
                                    .button(engine.i18n.t(lang, "CALL_HOLD"))
                                    .icon(IconName::Pause)
                                    .outline()
                                    .small()
                                    .clicked()
                            {
                                engine.call_engine.toggle_hold();
                            }
                            if ui
                                .button(engine.i18n.t(lang, "CALL_END"))
                                .icon(IconName::Phone)
                                .danger()
                                .small()
                                .clicked()
                            {
                                engine.call_engine.end_call();
                            }
                        }
                    });
                });
        });
        if call.state == CallState::Active {
            ui.request_repaint_after(std::time::Duration::from_secs(1));
        }
    }
}

fn compute_due_preset(preset: u8) -> Option<i64> {
    let now_ms = Utc::now().timestamp_millis();
    match preset {
        0 => None,
        1 => Some(now_ms + 3_600_000),
        2 => {
            let today = Local::now().date_naive();
            today
                .and_hms_opt(18, 0, 0)
                .and_then(|ndt| Local.from_local_datetime(&ndt).single())
                .map(|dt| dt.timestamp_millis())
                .or(Some(now_ms + 4 * 3_600_000))
        }
        3 => Some(now_ms + 86_400_000),
        4 => Some(now_ms + 7 * 86_400_000),
        _ => Some(now_ms + 86_400_000),
    }
}
