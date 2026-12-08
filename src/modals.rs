//! CPUI native modals & overlays:
//! - 9-Tab Settings Sheet (Generals, Security, Privacy, Sync, Theme, Notifications, Messages, Call, Utilities/Perf)
//! - Create Group Dialog, Create Poll Dialog, Create To-Do Dialog
//! - Signal E2EE 60-Digit Safety Number Verification Dialog
//! - Forward Message Dialog
//! - Floating Active VoIP/Video Call Overlay

use cpui::{Appearance, IconName, Place, Side, Ui};
use std::collections::HashSet;

use zalo_core::{BenchmarkReport, ZaloEngine};
use zalo_protocol::constants::settings_tab;
use zalo_protocol::models::*;

use crate::theme::{zalo_avatar, ZaloColors};

pub struct ModalsState {
    pub settings_tab: i32,
    pub last_benchmark: Option<BenchmarkReport>,
    pub settings_notice: Option<String>,

    pub group_name: String,
    pub selected_members: HashSet<String>,

    pub poll_question: String,
    pub poll_options: Vec<String>,
    pub poll_multi: bool,
    pub poll_anon: bool,

    pub todo_title: String,
    pub todo_desc: String,

    pub e2ee_modal_conv: Option<String>,
    pub forward_msg_content: Option<String>,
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
            settings_notice: None,
            group_name: String::new(),
            selected_members: HashSet::new(),
            poll_question: String::new(),
            poll_options: vec!["".into(), "".into(), "".into()],
            poll_multi: true,
            poll_anon: false,
            todo_title: String::new(),
            todo_desc: String::new(),
            e2ee_modal_conv: None,
            forward_msg_content: None,
        }
    }

    pub fn show_all(&mut self, ui: &mut Ui<'_>, engine: &mut ZaloEngine, colors: &ZaloColors) {
        self.show_settings_sheet(ui, engine);
        self.show_create_group_dialog(ui, engine);
        self.show_create_poll_dialog(ui, engine);
        self.show_create_todo_dialog(ui, engine);
        self.show_e2ee_dialog(ui, engine, colors);
        self.show_forward_dialog(ui, engine);
        self.show_call_overlay(ui, engine, colors);
    }

    fn show_settings_sheet(&mut self, ui: &mut Ui<'_>, engine: &mut ZaloEngine) {
        let lang = engine.settings.language;
        let title = engine.i18n.t(lang, "NAV_SETTINGS").to_string();
        let mut close_now = false;

        ui.sheet("settings")
            .title(title)
            .description("Zalo PC 26.11.12 — Rust CPUI Native Linux")
            .side(Side::Right)
            .size(660)
            .children(|ui| {
                ui.row().fill().gap(14).children(|ui| {
                    // Left 9-tab navigation column
                    ui.column().w(180).h_fill().gap(2).children(|ui| {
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

                    ui.separator();

                    // Right tab content
                    ui.scroll().fill().pr(6).children(|ui| {
                        let mut changed = false;
                        ui.column().w_fill().gap(10).children(|ui| match self.settings_tab {
                            settings_tab::GENERALS => {
                                ui.heading("Cài đặt chung / General");
                                ui.row().gap(8).items_center().children(|ui| {
                                    ui.text("Ngôn ngữ:");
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
                                        changed = true;
                                    }
                                });
                                ui.row().gap(8).items_center().children(|ui| {
                                    ui.text("Máy chủ:");
                                    if ui
                                        .tabs(
                                            &mut engine.settings.domain,
                                            &[
                                                ("zalo.me".to_string(), "VN (zalo.me)"),
                                                ("zaloapp.com".to_string(), "Intl (zaloapp.com)"),
                                            ],
                                        )
                                        .changed()
                                    {
                                        changed = true;
                                    }
                                });
                                changed |= ui
                                    .switch(
                                        &mut engine.settings.launch_on_startup,
                                        "Khởi chạy cùng Linux (~/.config/autostart)",
                                    )
                                    .changed();
                                changed |= ui
                                    .switch(
                                        &mut engine.settings.close_to_tray,
                                        "Thu gọn khay hệ thống khi đóng cửa sổ",
                                    )
                                    .changed();
                                if ui
                                    .button("Cài đặt lối tắt Linux (.desktop)")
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
                                                self.settings_notice = Some(format!("Đã cài {}", p.display()));
                                                ui.toast("Đã cài đặt lối tắt Linux .desktop").success();
                                            }
                                            Err(e) => self.settings_notice = Some(format!("Lỗi: {e}")),
                                        }
                                    }
                                }
                            }
                            settings_tab::SECURITY => {
                                ui.heading("Tài khoản & Bảo mật Signal E2EE");
                                ui.text(format_args!("Linux Client IMEI: {}", engine.api.imei())).mono().text_sm();
                                ui.text(format_args!(
                                    "Phiên Signal E2EE: {}  •  Registration ID: {}",
                                    engine.e2ee.session_count(),
                                    engine.e2ee.identity.registration_id
                                ))
                                .muted();
                                changed |= ui
                                    .switch(
                                        &mut engine.settings.e2ee_default_new_chats,
                                        "Tự động bật E2EE cho hội thoại 1:1 mới",
                                    )
                                    .changed();
                                ui.text("CSDL cục bộ: AES-256-CBC (v1) + SQLite WAL 89 bảng").text_sm().muted();
                            }
                            settings_tab::PRIVACY => {
                                ui.heading("Quyền riêng tư");
                                changed |= ui
                                    .switch(&mut engine.settings.send_seen_receipts, "Hiển thị trạng thái 'Đã xem'")
                                    .changed();
                                changed |= ui
                                    .switch(&mut engine.settings.send_typing_indicator, "Hiển thị 'Đang soạn tin...'")
                                    .changed();
                            }
                            settings_tab::SYNC => {
                                ui.heading("Đồng bộ tin nhắn & SQLite 89 bảng");
                                ui.text(format_args!("SQLite: {}", engine.storage.db_path().display()))
                                    .text_sm()
                                    .mono();
                                ui.text(format_args!(
                                    "Bảng đã khởi tạo: {} / 89  •  Tin nhắn cục bộ: {}",
                                    engine.perf.db_tables_count, engine.perf.cached_messages
                                ))
                                .muted();
                                if ui.button("Tối ưu hóa SQLite (VACUUM)").icon(IconName::Database).outline().clicked() {
                                    match engine.storage.vacuum() {
                                        Ok(()) => ui.toast("Đã tối ưu hóa SQLite WAL").success(),
                                        Err(e) => ui.toast(format!("Lỗi VACUUM: {e}")).danger(),
                                    };
                                }
                            }
                            settings_tab::THEME => {
                                ui.heading("Giao diện / Theme");
                                if ui
                                    .tabs(
                                        &mut engine.settings.theme,
                                        &[(AppTheme::Light, "Sáng (Zalo Classic)"), (AppTheme::Dark, "Tối (Zalo Dark)")],
                                    )
                                    .changed()
                                {
                                    changed = true;
                                    ui.set_appearance(match engine.settings.theme {
                                        AppTheme::Light => Appearance::Light,
                                        AppTheme::Dark => Appearance::Dark,
                                    });
                                }
                                ui.text(format_args!("Tỉ lệ giao diện: {:.0}%", engine.settings.font_scale * 100.0)).muted();
                                if ui.slider(&mut engine.settings.font_scale, 0.85..=1.25).w(240).changed() {
                                    changed = true;
                                    ui.set_zoom(engine.settings.font_scale);
                                }
                            }
                            settings_tab::NOTIFICATIONS => {
                                ui.heading("Thông báo Linux (D-Bus)");
                                changed |= ui
                                    .switch(&mut engine.settings.notifications_enabled, "Bật thông báo màn hình Linux")
                                    .changed();
                                changed |= ui
                                    .switch(&mut engine.settings.notification_preview, "Hiển thị nội dung xem trước")
                                    .changed();
                                changed |= ui
                                    .switch(&mut engine.settings.notification_sound, "Âm thanh thông báo")
                                    .changed();
                                if ui.button("Gửi thông báo thử nghiệm").icon(IconName::Bell).outline().clicked() {
                                    let ok = zalo_native::os_linux::send_desktop_notification(
                                        "Zalo Rust CPUI",
                                        "Thông báo Linux D-Bus hoạt động hoàn hảo!",
                                    );
                                    if ok {
                                        ui.toast("Đã gửi thông báo D-Bus!").success();
                                    } else {
                                        ui.toast("Không tìm thấy daemon thông báo trên phiên hiện tại").warning();
                                    }
                                }
                            }
                            settings_tab::MESSAGES => {
                                ui.heading("Tin nhắn");
                                changed |= ui
                                    .switch(&mut engine.settings.enter_to_send, "Nhấn Enter để gửi tin nhắn")
                                    .changed();
                            }
                            settings_tab::CALL => {
                                ui.heading("Cuộc gọi VoIP / Video (PipeWire + GStreamer)");
                                let b = &engine.call_engine.backend;
                                ui.text(format_args!(
                                    "PipeWire: {}  •  PulseAudio: {}  •  GStreamer WebRTC: {}",
                                    if b.pipewire_active { "Sẵn sàng" } else { "Tắt" },
                                    if b.pulseaudio_active { "Sẵn sàng" } else { "Tắt" },
                                    if b.gstreamer_webrtc_ready { "Sẵn sàng" } else { "Signaling" },
                                ));
                                ui.text(format_args!("Codecs: {}", b.supported_codecs.join(", "))).muted().text_sm();
                            }
                            settings_tab::UTILITIES | _ => {
                                ui.heading("Hiệu suất CPUI (CPU-Rendered, Zero GPU Bloat)");
                                ui.text(format_args!(
                                    "RSS: {:.1} MB  •  Khởi động: {:.1} ms  •  DB: {:.0} µs  •  FTS5: {:.0} µs",
                                    engine.perf.rss_mb,
                                    engine.perf.startup_ms,
                                    engine.perf.db_query_us,
                                    engine.perf.search_us
                                ));
                                if ui.button("Chạy Benchmark Hiệu suất").icon(IconName::Rocket).primary().clicked() {
                                    if let Ok(rep) = ZaloEngine::run_benchmark_suite() {
                                        self.last_benchmark = Some(rep);
                                    }
                                }
                                if let Some(b) = &self.last_benchmark {
                                    ui.card().w_fill().p(10).gap(4).children(|ui| {
                                        ui.text(format_args!("89 bảng SQLite: {} verified", b.sqlite_89_tables_verified)).text_sm();
                                        ui.text(format_args!(
                                            "5,000 tin AES+FTS5: {:.1} ms ({:.0} msg/s)",
                                            b.batch_insert_5000_msgs_ms, b.insert_msgs_per_sec
                                        ))
                                        .text_sm();
                                        ui.text(format_args!("FTS5 tiếng Việt: {:.0} µs", b.vietnamese_fts5_search_us)).text_sm();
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
                    if ui.button("Đóng").outline().clicked() {
                        close_now = true;
                    }
                });
            });

        if close_now {
            ui.close_dialog("settings");
        }
    }

    fn show_create_group_dialog(&mut self, ui: &mut Ui<'_>, engine: &mut ZaloEngine) {
        let mut close_now = false;
        ui.dialog("create_group").title("Tạo nhóm chat mới").children(|ui| {
            ui.column().w_fill().gap(10).children(|ui| {
                ui.text_input(&mut self.group_name)
                    .placeholder("Nhập tên nhóm...")
                    .autofocus();
                ui.text("Chọn thành viên:").text_sm().muted();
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
                    if ui.button("Hủy").outline().clicked() {
                        close_now = true;
                    }
                    if ui
                        .button("Tạo nhóm")
                        .icon(IconName::Users)
                        .primary()
                        .disabled(self.group_name.trim().is_empty())
                        .clicked()
                    {
                        let members: Vec<String> = self.selected_members.iter().cloned().collect();
                        let _ = engine.create_group_local(self.group_name.trim(), members);
                        self.group_name.clear();
                        self.selected_members.clear();
                        ui.toast("Đã tạo nhóm mới!").success();
                        close_now = true;
                    }
                });
            });
        });
        if close_now {
            ui.close_dialog("create_group");
        }
    }

    fn show_create_poll_dialog(&mut self, ui: &mut Ui<'_>, engine: &mut ZaloEngine) {
        let mut close_now = false;
        ui.dialog("create_poll").title("Tạo bình chọn mới").children(|ui| {
            ui.column().w_fill().gap(8).children(|ui| {
                ui.text_input(&mut self.poll_question)
                    .placeholder("Nhập câu hỏi bình chọn...")
                    .autofocus();
                for (i, opt) in self.poll_options.iter_mut().enumerate() {
                    ui.key(i, |ui| {
                        ui.text_input(opt).placeholder(format!("Phương án {}", i + 1));
                    });
                }
                if ui.button("Thêm phương án").icon(IconName::Plus).small().outline().clicked()
                    && self.poll_options.len() < 8
                {
                    self.poll_options.push(String::new());
                }
                ui.checkbox(&mut self.poll_multi, "Cho phép chọn nhiều phương án");
                ui.checkbox(&mut self.poll_anon, "Bình chọn ẩn danh");
                ui.row().w_fill().gap(8).justify_end().children(|ui| {
                    if ui.button("Hủy").outline().clicked() {
                        close_now = true;
                    }
                    if ui
                        .button("Tạo bình chọn")
                        .primary()
                        .disabled(self.poll_question.trim().is_empty())
                        .clicked()
                    {
                        if let Some(cid) = engine.active_conv_id.clone() {
                            let _ = engine.send_poll_message(
                                &cid,
                                self.poll_question.trim(),
                                self.poll_options.clone(),
                                self.poll_multi,
                                self.poll_anon,
                            );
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

    fn show_create_todo_dialog(&mut self, ui: &mut Ui<'_>, engine: &mut ZaloEngine) {
        let mut close_now = false;
        ui.dialog("create_todo").title("Giao việc Zalo To-Do").children(|ui| {
            ui.column().w_fill().gap(10).children(|ui| {
                ui.text_input(&mut self.todo_title)
                    .placeholder("Tiêu đề công việc...")
                    .autofocus();
                ui.textarea(&mut self.todo_desc)
                    .placeholder("Mô tả chi tiết...")
                    .multiline(3);
                ui.row().w_fill().gap(8).justify_end().children(|ui| {
                    if ui.button("Hủy").outline().clicked() {
                        close_now = true;
                    }
                    if ui
                        .button("Lưu To-Do")
                        .icon(IconName::SquareCheck)
                        .primary()
                        .disabled(self.todo_title.trim().is_empty())
                        .clicked()
                    {
                        let cid = engine.active_conv_id.clone();
                        let _ = engine.create_todo_item(
                            self.todo_title.trim(),
                            self.todo_desc.trim(),
                            cid,
                        );
                        self.todo_title.clear();
                        self.todo_desc.clear();
                        ui.toast("Đã tạo công việc To-Do!").success();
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
        let mut close_now = false;
        ui.dialog("e2ee_verify")
            .title("Xác minh Mã an toàn (Signal E2EE)")
            .children(|ui| {
                ui.column().w_fill().gap(10).children(|ui| {
                    ui.text("Hội thoại được bảo vệ bởi Signal Protocol v3 (X3DH + Double Ratchet + AES-256-CBC + HMAC-SHA256).")
                        .text_sm()
                        .muted();
                    if let Some(sn) = engine.e2ee.safety_number_for(&conv_id) {
                        ui.card().w_fill().p(12).gap(6).children(|ui| {
                            ui.text("Mã an toàn 60 chữ số (Safety Number):").font_semibold().text_sm();
                            ui.text(&sn).mono().text_color(colors.e2ee);
                        });
                        ui.row().w_fill().gap(8).justify_end().children(|ui| {
                            if ui.button("Sao chép").icon(IconName::Copy).outline().clicked() {
                                ui.copy_text(&sn);
                                ui.toast("Đã sao chép mã an toàn 60 chữ số!").success();
                            }
                            if ui.button("Đóng").primary().clicked() {
                                close_now = true;
                            }
                        });
                    } else {
                        ui.text("Chưa thiết lập khóa E2EE với hội thoại này.").muted();
                        if ui.button("Đóng").outline().clicked() {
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

    fn show_forward_dialog(&mut self, ui: &mut Ui<'_>, engine: &mut ZaloEngine) {
        let Some(content) = self.forward_msg_content.clone() else {
            return;
        };
        let mut close_now = false;
        ui.dialog("forward_msg").title("Chuyển tiếp tin nhắn").children(|ui| {
            ui.column().w_fill().gap(8).children(|ui| {
                ui.card().w_fill().p(8).children(|ui| {
                    ui.text(&content).text_sm().italic();
                });
                let convs: Vec<(String, String)> = engine
                    .conversations
                    .iter()
                    .map(|c| (c.id.clone(), c.title.clone()))
                    .collect();
                ui.scroll().w_fill().h(180).children(|ui| {
                    ui.column().w_fill().gap(4).children(|ui| {
                        for (cid, title) in convs {
                            if ui.button(&title).icon(IconName::Send).ghost().w_fill().clicked() {
                                let _ = engine.send_text_message(&cid, &content, None);
                                ui.toast(format!("Đã chuyển tiếp đến {title}")).success();
                                close_now = true;
                            }
                        }
                    });
                });
                if ui.button("Hủy").outline().clicked() {
                    close_now = true;
                }
            });
        });
        if close_now {
            ui.close_dialog("forward_msg");
            self.forward_msg_content = None;
        }
    }

    fn show_call_overlay(&mut self, ui: &mut Ui<'_>, engine: &mut ZaloEngine, colors: &ZaloColors) {
        let Some(call) = engine.call_engine.active.clone() else {
            return;
        };
        let elapsed = engine.call_engine.elapsed_secs();
        ui.overlay(Place::Center).children(|ui| {
            ui.column()
                .w(320)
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
                        CallState::OutgoingRinging => "Đang đổ chuông...".into(),
                        CallState::Active => {
                            format!("{:02}:{:02} — Đang kết nối (PipeWire)", elapsed / 60, elapsed % 60)
                        }
                        CallState::OnHold => "Đang tạm giữ".into(),
                        _ => format!("{:?}", call.state),
                    };
                    ui.text(status_str).text_sm().muted();
                    if call.cam_enabled {
                        ui.badge("Camera ON (VP9/H264)").success().icon(IconName::Video);
                    }
                    if call.screen_sharing {
                        ui.badge("Đang chia sẻ màn hình Linux").primary().icon(IconName::Monitor);
                    }
                    ui.row().gap(6).flex_wrap().justify_center().children(|ui| {
                        if call.state == CallState::OutgoingRinging
                            && ui.button("Kết nối").icon(IconName::Phone).primary().small().clicked()
                        {
                            engine.call_engine.accept();
                        }
                        if ui
                            .button(if call.mic_muted { "Bật Mic" } else { "Tắt Mic" })
                            .icon(if call.mic_muted { IconName::MicOff } else { IconName::Mic })
                            .outline()
                            .small()
                            .clicked()
                        {
                            engine.call_engine.toggle_mic();
                        }
                        if ui
                            .button(if call.cam_enabled { "Tắt Cam" } else { "Bật Cam" })
                            .icon(IconName::Video)
                            .outline()
                            .small()
                            .clicked()
                        {
                            engine.call_engine.toggle_cam();
                        }
                        if ui
                            .button("Màn hình")
                            .icon(IconName::Monitor)
                            .outline()
                            .small()
                            .clicked()
                        {
                            engine.call_engine.toggle_screenshare();
                        }
                        if ui
                            .button("Kết thúc")
                            .icon(IconName::Phone)
                            .danger()
                            .small()
                            .clicked()
                        {
                            engine.call_engine.end_call();
                        }
                    });
                });
        });
        if call.state == CallState::Active {
            ui.request_repaint_after(std::time::Duration::from_secs(1));
        }
    }
}
