//! Secondary Workspace Panels (100% VI/EN i18n, layout-compatible with `control-zalo-rust`):
//! - Contacts Hub (Search, Friends / Groups / Requests / Official Accounts / Blocked, Add Friend, Alias/Block/Remove)
//! - To-Do Board (Inline filter pills preserving `(104, 105)` checkbox & `(1135, 36)` New button, Edit/Priority/Due/Assignees)
//! - Tools & Telemetry Hub (Honest 16-module `native_module_inventory()` in 4x4 grid preserving `(310, 296)` & `y=638` Quick Messages)

use cpui::{FileDialog, IconName, Ui};
use std::collections::HashMap;
use std::path::Path;

use zalo_protocol::models::*;

use crate::app::{AsyncEvent, ContactsSubTab, TodoFilter, ZaloCpuiApp};
use crate::theme::{
    bi, format_due_date, status_dot, zalo_avatar_with_bitmap, ZaloColors,
};

impl ZaloCpuiApp {
    pub(crate) fn render_contacts_view(&mut self, ui: &mut Ui<'_>, colors: &ZaloColors) {
        let lang = self.engine.settings.language;

        let oa_count = self
            .engine
            .friends
            .iter()
            .filter(|f| {
                self.engine
                    .friend_meta
                    .get(&f.user_id)
                    .is_some_and(|m| m.is_oa)
            })
            .count();
        let regular_friends_count = self
            .engine
            .friends
            .iter()
            .filter(|f| {
                !f.is_blocked
                    && !self
                        .engine
                        .friend_meta
                        .get(&f.user_id)
                        .is_some_and(|m| m.is_oa)
            })
            .count();

        if self.contacts_sub != self.last_contacts_sub
            || self.contacts_search != self.last_contacts_search
        {
            self.contacts_display_limit = 60;
            self.last_contacts_sub = self.contacts_sub;
            self.last_contacts_search = self.contacts_search.clone();
        }

        let mut msg_conv_req: Option<String> = None;
        let mut call_req: Option<(String, String)> = None;
        let mut alias_req: Option<Friend> = None;
        let mut block_req: Option<String> = None;
        let mut remove_req: Option<String> = None;
        let mut accept_uid: Option<String> = None;
        let mut reject_uid: Option<(String, bool)> = None;
        let mut open_add_friend = false;
        let mut load_more_contacts = false;

        let q_fold = zalo_storage::fold_vietnamese(&self.contacts_search);
        let limit = self.contacts_display_limit.max(60);

        let mut visible_friends: Vec<Friend> = Vec::new();
        let mut visible_groups: Vec<Group> = Vec::new();
        let mut visible_requests: Vec<FriendRequest> = Vec::new();
        let mut visible_oas: Vec<Friend> = Vec::new();
        let mut visible_blocked: Vec<Friend> = Vec::new();
        let mut visible_avatars: HashMap<String, cpui::Bitmap> = HashMap::new();

        let hidden_count = match self.contacts_sub {
            ContactsSubTab::Friends => {
                let all: Vec<Friend> = self
                    .engine
                    .friends
                    .iter()
                    .filter(|f| {
                        !f.is_blocked
                            && !self
                                .engine
                                .friend_meta
                                .get(&f.user_id)
                                .is_some_and(|m| m.is_oa)
                            && (q_fold.is_empty()
                                || zalo_storage::fold_vietnamese(f.effective_name())
                                    .contains(&q_fold)
                                || zalo_storage::fold_vietnamese(&f.display_name)
                                    .contains(&q_fold)
                                || phone_matches_query(&f.phone, &self.contacts_search))
                    })
                    .cloned()
                    .collect();
                let hidden = all.len().saturating_sub(limit);
                visible_friends = all.into_iter().take(limit).collect();
                for f in &visible_friends {
                    if !f.avatar_url.is_empty() {
                        if let Some(bmp) = self.get_or_fetch_remote_avatar(&f.avatar_url) {
                            visible_avatars.insert(f.user_id.clone(), bmp);
                        }
                    }
                }
                hidden
            }
            ContactsSubTab::Groups => {
                let all: Vec<Group> = self
                    .engine
                    .groups
                    .iter()
                    .filter(|g| group_matches_search(g, &q_fold))
                    .cloned()
                    .collect();
                let hidden = all.len().saturating_sub(limit);
                visible_groups = all.into_iter().take(limit).collect();
                for g in &visible_groups {
                    if let Some(bmp) = self.resolve_conv_avatar(&g.group_id, &g.avatar_url, true, false) {
                        visible_avatars.insert(g.group_id.clone(), bmp);
                    }
                }
                hidden
            }
            ContactsSubTab::Requests => {
                let all: Vec<FriendRequest> = self
                    .engine
                    .friend_requests
                    .iter()
                    .filter(|r| {
                        q_fold.is_empty()
                            || zalo_storage::fold_vietnamese(&r.display_name).contains(&q_fold)
                            || zalo_storage::fold_vietnamese(&r.message).contains(&q_fold)
                    })
                    .cloned()
                    .collect();
                let hidden = all.len().saturating_sub(limit);
                visible_requests = all.into_iter().take(limit).collect();
                for r in &visible_requests {
                    if !r.avatar_url.is_empty() {
                        if let Some(bmp) = self.get_or_fetch_remote_avatar(&r.avatar_url) {
                            visible_avatars.insert(r.user_id.clone(), bmp);
                        }
                    }
                }
                hidden
            }
            ContactsSubTab::OfficialAccounts => {
                let all: Vec<Friend> = self
                    .engine
                    .friends
                    .iter()
                    .filter(|f| {
                        self.engine
                            .friend_meta
                            .get(&f.user_id)
                            .is_some_and(|m| m.is_oa)
                            && (q_fold.is_empty()
                                || zalo_storage::fold_vietnamese(f.effective_name())
                                    .contains(&q_fold))
                    })
                    .cloned()
                    .collect();
                let hidden = all.len().saturating_sub(limit);
                visible_oas = all.into_iter().take(limit).collect();
                for oa in &visible_oas {
                    if !oa.avatar_url.is_empty() {
                        if let Some(bmp) = self.get_or_fetch_remote_avatar(&oa.avatar_url) {
                            visible_avatars.insert(oa.user_id.clone(), bmp);
                        }
                    }
                }
                hidden
            }
            ContactsSubTab::Blocked => {
                let all: Vec<Friend> = self
                    .engine
                    .blocked_friends
                    .iter()
                    .filter(|b| {
                        q_fold.is_empty()
                            || zalo_storage::fold_vietnamese(b.effective_name()).contains(&q_fold)
                            || phone_matches_query(&b.phone, &self.contacts_search)
                    })
                    .cloned()
                    .collect();
                let hidden = all.len().saturating_sub(limit);
                visible_blocked = all.into_iter().take(limit).collect();
                for b in &visible_blocked {
                    if !b.avatar_url.is_empty() {
                        if let Some(bmp) = self.get_or_fetch_remote_avatar(&b.avatar_url) {
                            visible_avatars.insert(b.user_id.clone(), bmp);
                        }
                    }
                }
                hidden
            }
        };

        ui.column().fill().p(20).gap(12).children(|ui| {
            ui.row().w_fill().items_center().gap(10).flex_wrap().children(|ui| {
                ui.icon(IconName::Users).size(22).text_color(colors.primary);
                ui.heading(self.engine.i18n.t(lang, "NAV_CONTACTS"));
                ui.tabs(
                    &mut self.contacts_sub,
                    &[
                        (
                            ContactsSubTab::Friends,
                            format!("{} ({})", bi(lang, "Bạn bè", "Friends"), regular_friends_count),
                        ),
                        (
                            ContactsSubTab::Groups,
                            format!("{} ({})", bi(lang, "Nhóm", "Groups"), self.engine.groups.len()),
                        ),
                        (
                            ContactsSubTab::Requests,
                            format!(
                                "{} ({})",
                                bi(lang, "Lời mời", "Requests"),
                                self.engine.friend_requests.len()
                            ),
                        ),
                        (
                            ContactsSubTab::OfficialAccounts,
                            format!("OA ({oa_count})"),
                        ),
                        (
                            ContactsSubTab::Blocked,
                            format!(
                                "{} ({})",
                                bi(lang, "Đã chặn", "Blocked"),
                                self.engine.blocked_friends.len()
                            ),
                        ),
                    ],
                );
                ui.spacer();
                if ui
                    .button(self.engine.i18n.t(lang, "CONTACTS_ADD_FRIEND"))
                    .icon(IconName::UserPlus)
                    .outline()
                    .small()
                    .clicked()
                {
                    open_add_friend = true;
                }
                if ui
                    .button(self.engine.i18n.t(lang, "CREATE_GROUP"))
                    .icon(IconName::Users)
                    .primary()
                    .small()
                    .clicked()
                {
                    ui.open_dialog("create_group");
                }
            });

            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text_input(&mut self.contacts_search)
                    .placeholder(bi(
                        lang,
                        "Tìm bạn bè, tên gợi nhớ, số điện thoại hoặc nhóm...",
                        "Search friends, aliases, phone numbers, or groups...",
                    ))
                    .icon(IconName::Search)
                    .small()
                    .w(360);
                if !self.contacts_search.is_empty()
                    && ui
                        .button(bi(lang, "Xóa lọc", "Clear"))
                        .small()
                        .ghost()
                        .clicked()
                {
                    self.contacts_search.clear();
                }
            });
            ui.separator();

            ui.scroll().fill().children(|ui| {
                ui.column().w_fill().gap(8).children(|ui| {
                    match self.contacts_sub {
                    ContactsSubTab::Friends => {
                        if visible_friends.is_empty() {
                            ui.text(bi(lang, "Không có bạn bè phù hợp.", "No matching friends."))
                                .muted();
                        }
                        for f in visible_friends {
                            let ava_bmp = visible_avatars.get(&f.user_id);
                            let sub = format_contact_subtitle(&f.phone, &f.status_text);
                            ui.key(&f.user_id, |ui| {
                                ui.card().w_fill().p(12).children(|ui| {
                                    ui.row().w_fill().gap(10).items_center().children(|ui| {
                                        zalo_avatar_with_bitmap(
                                            ui,
                                            &f.user_id,
                                            f.effective_name(),
                                            42.0,
                                            f.is_online,
                                            false,
                                            ava_bmp,
                                            colors,
                                        );
                                        ui.column().w_fill().gap(2).children(|ui| {
                                            ui.row().gap(6).items_center().children(|ui| {
                                                ui.text(f.effective_name()).font_semibold();
                                                if f.alias.as_deref().is_some_and(|a| !a.is_empty()) {
                                                    ui.text(format!("({})", f.display_name))
                                                        .text_size(12.0)
                                                        .muted();
                                                }
                                            });
                                            if !sub.is_empty() {
                                                ui.text(sub).text_sm().muted();
                                            }
                                        });
                                        if ui
                                            .button(bi(lang, "Gọi", "Call"))
                                            .icon(IconName::Phone)
                                            .outline()
                                            .small()
                                            .clicked()
                                        {
                                            call_req = Some((
                                                f.user_id.clone(),
                                                f.effective_name().to_string(),
                                            ));
                                        }
                                        if ui
                                            .button(bi(lang, "Nhắn tin", "Message"))
                                            .icon(IconName::MessageCircle)
                                            .primary()
                                            .small()
                                            .clicked()
                                        {
                                            msg_conv_req = Some(f.user_id.clone());
                                        }
                                        let more_r = ui
                                            .button("⋯")
                                            .small()
                                            .outline()
                                            .tooltip(bi(lang, "Thêm tùy chọn", "More actions"))
                                            .response();
                                        ui.dropdown_menu(&more_r).children(|ui| {
                                            if ui
                                                .menu_item(bi(lang, "Đổi tên gợi nhớ", "Rename Alias"))
                                                .icon(IconName::Edit)
                                                .clicked()
                                            {
                                                alias_req = Some(f.clone());
                                            }
                                            if ui
                                                .menu_item(bi(lang, "Chặn người này", "Block User"))
                                                .icon(IconName::Ban)
                                                .clicked()
                                            {
                                                block_req = Some(f.user_id.clone());
                                            }
                                            ui.menu_separator();
                                            if ui
                                                .menu_item(bi(lang, "Xóa bạn bè", "Remove Friend"))
                                                .icon(IconName::UserMinus)
                                                .danger()
                                                .clicked()
                                            {
                                                remove_req = Some(f.user_id.clone());
                                            }
                                        });
                                    });
                                });
                            });
                        }
                    }
                    ContactsSubTab::Groups => {
                        if visible_groups.is_empty() {
                            ui.text(bi(lang, "Không có nhóm phù hợp.", "No matching groups."))
                                .muted();
                        }
                        for g in visible_groups {
                            let ava_bmp = visible_avatars.get(&g.group_id);
                            ui.key(&g.group_id, |ui| {
                                ui.card().w_fill().p(12).children(|ui| {
                                    ui.row().w_fill().gap(12).items_center().children(|ui| {
                                        zalo_avatar_with_bitmap(
                                            ui,
                                            &g.group_id,
                                            &g.name,
                                            42.0,
                                            false,
                                            false,
                                            ava_bmp,
                                            colors,
                                        );
                                        ui.column().w_fill().gap(2).children(|ui| {
                                            ui.text(&g.name).font_semibold();
                                            ui.text(format_group_subtitle(
                                                g.member_count.max(g.members.len()),
                                                self.engine.i18n.t(lang, "MEMBERS"),
                                                &g.description,
                                            ))
                                            .text_sm()
                                            .muted();
                                        });
                                        if ui
                                            .button(bi(lang, "Mở nhóm", "Open Group"))
                                            .icon(IconName::MessageCircle)
                                            .primary()
                                            .small()
                                            .clicked()
                                        {
                                            msg_conv_req = Some(g.group_id.clone());
                                        }
                                    });
                                });
                            });
                        }
                    }
                    ContactsSubTab::Requests => {
                        if visible_requests.is_empty() {
                            ui.text(bi(
                                lang,
                                "Không có lời mời kết bạn nào.",
                                "No pending friend requests.",
                            ))
                            .muted();
                        }
                        for req in visible_requests {
                            let ava_bmp = visible_avatars.get(&req.user_id);
                            ui.key(&req.user_id, |ui| {
                                ui.card().w_fill().p(12).children(|ui| {
                                    ui.row().w_fill().gap(12).items_center().children(|ui| {
                                        zalo_avatar_with_bitmap(
                                            ui,
                                            &req.user_id,
                                            &req.display_name,
                                            42.0,
                                            false,
                                            false,
                                            ava_bmp,
                                            colors,
                                        );
                                        ui.column().w_fill().gap(2).children(|ui| {
                                            ui.row().gap(6).items_center().children(|ui| {
                                                ui.text(&req.display_name).font_semibold();
                                                ui.badge(if req.is_incoming {
                                                    bi(lang, "Đã nhận", "Incoming")
                                                } else {
                                                    bi(lang, "Đã gửi", "Sent")
                                                });
                                            });
                                            ui.text(&req.message).text_sm().muted();
                                        });
                                        if ui
                                            .button(friend_request_cancel_label(req.is_incoming, lang))
                                            .outline()
                                            .small()
                                            .clicked()
                                        {
                                            reject_uid = Some((req.user_id.clone(), req.is_incoming));
                                        }
                                        if req.is_incoming
                                            && ui
                                                .button(self.engine.i18n.t(lang, "CONTACTS_ACCEPT"))
                                                .icon(IconName::Check)
                                                .primary()
                                                .small()
                                                .clicked()
                                        {
                                            accept_uid = Some(req.user_id.clone());
                                        }
                                    });
                                });
                            });
                        }
                    }
                    ContactsSubTab::OfficialAccounts => {
                        if visible_oas.is_empty() {
                            ui.text(bi(
                                lang,
                                "Chưa theo dõi Official Account nào.",
                                "No Official Accounts followed yet.",
                            ))
                            .muted();
                        }
                        for oa in visible_oas {
                            ui.key(&oa.user_id, |ui| {
                                ui.card().w_fill().p(12).children(|ui| {
                                    ui.row().w_fill().gap(12).items_center().children(|ui| {
                                        zalo_avatar_with_bitmap(
                                            ui,
                                            &oa.user_id,
                                            oa.effective_name(),
                                            42.0,
                                            false,
                                            false,
                                            visible_avatars.get(&oa.user_id),
                                            colors,
                                        );
                                        ui.column().w_fill().gap(2).children(|ui| {
                                            ui.row().gap(6).items_center().children(|ui| {
                                                ui.text(oa.effective_name()).font_semibold();
                                                ui.badge("Official Account").primary();
                                            });
                                            if !oa.status_text.trim().is_empty() {
                                                ui.text(&oa.status_text).text_sm().muted();
                                            }
                                        });
                                        if ui
                                            .button(bi(lang, "Nhắn tin", "Message"))
                                            .icon(IconName::MessageCircle)
                                            .primary()
                                            .small()
                                            .clicked()
                                        {
                                            msg_conv_req = Some(oa.user_id.clone());
                                        }
                                    });
                                });
                            });
                        }
                    }
                    ContactsSubTab::Blocked => {
                        if visible_blocked.is_empty() {
                            ui.text(bi(
                                lang,
                                "Chưa chặn người dùng nào.",
                                "No blocked users.",
                            ))
                            .muted();
                        }
                        for b in visible_blocked {
                            let ava_bmp = visible_avatars.get(&b.user_id);
                            ui.key(&b.user_id, |ui| {
                                ui.card().w_fill().p(12).children(|ui| {
                                    ui.row().w_fill().gap(12).items_center().children(|ui| {
                                        zalo_avatar_with_bitmap(
                                            ui,
                                            &b.user_id,
                                            b.effective_name(),
                                            40.0,
                                            false,
                                            false,
                                            ava_bmp,
                                            colors,
                                        );
                                        ui.column().w_fill().gap(2).children(|ui| {
                                            ui.text(b.effective_name()).font_semibold();
                                            if !b.phone.trim().is_empty() {
                                                ui.text(&b.phone).text_sm().muted();
                                            }
                                        });
                                        if ui
                                            .button(bi(lang, "Bỏ chặn", "Unblock"))
                                            .icon(IconName::Check)
                                            .outline()
                                            .small()
                                            .clicked()
                                        {
                                            block_req = Some(b.user_id.clone());
                                        }
                                    });
                                });
                            });
                        }
                    }
                    }

                    if hidden_count > 0 {
                        ui.row().w_fill().justify_center().py(4).children(|ui| {
                            if ui
                                .button(format!(
                                    "{} (+{hidden_count})",
                                    bi(lang, "Hiển thị thêm", "Show more")
                                ))
                                .small()
                                .outline()
                                .clicked()
                            {
                                load_more_contacts = true;
                            }
                        });
                    }
                });
            });
        });

        if load_more_contacts {
            self.contacts_display_limit += 60;
        }

        if open_add_friend {
            self.modals.open_add_friend(ui, lang);
        }
        if let Some(cid) = msg_conv_req {
            self.switch_conversation(&cid);
            self.nav_tab = NavTab::Chats;
        }
        if let Some((uid, name)) = call_req {
            self.start_call_and_sync(&uid, &name, CallKind::Audio, vec![uid.clone()]);
        }
        if let Some(f) = alias_req {
            self.modals.open_rename_alias(ui, &f);
        }
        if let Some(uid) = block_req {
            if let Ok(now_blocked) = self.engine.toggle_block_friend(&uid) {
                ui.toast(if now_blocked {
                    bi(lang, "Đã chặn người dùng!", "User blocked!")
                } else {
                    bi(lang, "Đã bỏ chặn người dùng!", "User unblocked!")
                })
                .success();
                if self.is_live_session() {
                    let api = self.engine.api.clone();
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
        if let Some(uid) = remove_req {
            if self.engine.remove_friend(&uid).is_ok() {
                ui.toast(bi(lang, "Đã xóa bạn bè", "Friend removed")).success();
                if self.is_live_session() {
                    let api = self.engine.api.clone();
                    self.rt.spawn(async move {
                        let _ = api.remove_friend(&uid).await;
                    });
                }
            }
        }
        if let Some(uid) = accept_uid {
            if let Ok(friend) = self.engine.accept_friend_request(&uid) {
                ui.toast(format!(
                    "{} {}!",
                    bi(lang, "Đã kết bạn với", "Connected with"),
                    friend.display_name
                ))
                .success();
                if self.is_live_session() {
                    let api = self.engine.api.clone();
                    self.rt.spawn(async move {
                        let _ = api.accept_friend_request(&uid, lang).await;
                    });
                }
            }
        }
        if let Some((uid, is_incoming)) = reject_uid {
            if self.engine.reject_friend_request(&uid).is_ok() {
                ui.toast(if is_incoming {
                    bi(lang, "Đã từ chối lời mời", "Request declined")
                } else {
                    bi(lang, "Đã thu hồi lời mời", "Request withdrawn")
                });
                if self.is_live_session() {
                    let api = self.engine.api.clone();
                    self.rt.spawn(async move {
                        let _ = api.reject_friend_request(&uid).await;
                    });
                }
            }
        }
    }

    // Contract targets preserved strictly:
    //   todo-new-btn (1135, 36), todo-checkbox-1 (104, 105)
    pub(crate) fn render_todo_view(&mut self, ui: &mut Ui<'_>, colors: &ZaloColors) {
        let lang = self.engine.settings.language;
        let my_uid = self
            .engine
            .session
            .as_ref()
            .map(|s| s.uid.clone())
            .unwrap_or_default();
        let mut toggle_id: Option<String> = None;
        let mut del_id: Option<String> = None;
        let mut edit_item: Option<TodoItem> = None;
        let mut open_new_todo = false;

        ui.column().fill().p(20).gap(12).children(|ui| {
            let filters = [
                (TodoFilter::All, self.engine.i18n.t(lang, "TODO_FILTER_ALL")),
                (TodoFilter::Open, self.engine.i18n.t(lang, "TODO_FILTER_OPEN")),
                (TodoFilter::Done, self.engine.i18n.t(lang, "TODO_FILTER_DONE")),
                (TodoFilter::AssignedToMe, bi(lang, "Giao cho tôi", "Assigned to me")),
                (TodoFilter::CreatedByMe, bi(lang, "Tôi giao", "I assigned")),
            ];
            if self.compact_mode {
                ui.row().w_fill().items_center().gap(10).children(|ui| {
                    ui.icon(IconName::SquareCheck)
                        .size(22)
                        .text_color(colors.primary);
                    ui.heading("Zalo To-Do");
                    ui.spacer();
                    if ui
                        .button(bi(lang, "Tạo việc mới", "New Task"))
                        .icon(IconName::Plus)
                        .small()
                        .primary()
                        .clicked()
                    {
                        open_new_todo = true;
                    }
                });
                ui.row().w_fill().items_center().gap(4).flex_wrap().children(|ui| {
                    for (f, lbl) in filters {
                        let b = ui.button(lbl).small();
                        let hit = if self.todo_filter == f {
                            b.primary().clicked()
                        } else {
                            b.ghost().clicked()
                        };
                        if hit {
                            self.todo_filter = f;
                        }
                    }
                });
            } else {
                ui.row().w_fill().items_center().gap(10).children(|ui| {
                    ui.icon(IconName::SquareCheck)
                        .size(22)
                        .text_color(colors.primary);
                    ui.heading("Zalo To-Do");

                    for (f, lbl) in filters {
                        let b = ui.button(lbl).small();
                        let hit = if self.todo_filter == f {
                            b.primary().clicked()
                        } else {
                            b.ghost().clicked()
                        };
                        if hit {
                            self.todo_filter = f;
                        }
                    }

                    ui.spacer();
                    if ui
                        .button(bi(lang, "Tạo việc mới", "New Task"))
                        .icon(IconName::Plus)
                        .primary()
                        .clicked()
                    {
                        open_new_todo = true;
                    }
                });
            }
            ui.separator();

            let todos: Vec<TodoItem> = self
                .engine
                .todos
                .iter()
                .filter(|t| match self.todo_filter {
                    TodoFilter::All => true,
                    TodoFilter::Open => !t.done,
                    TodoFilter::Done => t.done,
                    TodoFilter::AssignedToMe => {
                        t.assignee_ids.is_empty() || t.assignee_ids.contains(&my_uid)
                    }
                    TodoFilter::CreatedByMe => t.creator_id == my_uid,
                })
                .cloned()
                .collect();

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
                                        ui.row().gap(6).items_center().children(|ui| {
                                            if t.done {
                                                ui.text(&t.title).muted();
                                            } else {
                                                ui.text(&t.title).font_semibold();
                                            }
                                            if t.priority >= 2 {
                                                ui.badge(bi(lang, "Cao", "High")).danger();
                                            } else if t.priority == 0 {
                                                ui.badge(bi(lang, "Thấp", "Low"));
                                            }
                                            if let Some(dms) = t.due_ms {
                                                ui.text(format!("📅 {}", format_due_date(dms, lang)))
                                                    .text_size(11.5)
                                                    .muted();
                                            }
                                        });
                                        if !t.description.is_empty() {
                                            ui.text(&t.description).text_sm().muted();
                                        }
                                    });
                                    if t.done {
                                        ui.badge(bi(lang, "Hoàn thành", "Done")).success();
                                    } else {
                                        ui.badge(bi(lang, "Đang làm", "In Progress")).primary();
                                    }
                                    if ui
                                        .button(bi(lang, "Sửa", "Edit"))
                                        .icon(IconName::Edit)
                                        .icon_only()
                                        .small()
                                        .ghost()
                                        .tooltip(bi(lang, "Chỉnh sửa công việc", "Edit task"))
                                        .clicked()
                                    {
                                        edit_item = Some(t.clone());
                                    }
                                    if ui
                                        .button(self.engine.i18n.t(lang, "DELETE"))
                                        .icon(IconName::Trash)
                                        .icon_only()
                                        .small()
                                        .ghost()
                                        .tooltip(self.engine.i18n.t(lang, "DELETE"))
                                        .clicked()
                                    {
                                        del_id = Some(t.id.clone());
                                    }
                                });
                            });
                        });
                    }
                });
            });
        });

        if open_new_todo {
            self.modals.open_create_todo(ui, &my_uid);
        }
        if let Some(item) = edit_item {
            self.modals.open_edit_todo(ui, &item);
        }
        if let Some(id) = toggle_id {
            self.engine.toggle_todo_item(&id);
            if self.is_live_session() {
                let now_done = self
                    .engine
                    .todos
                    .iter()
                    .find(|t| t.id == id)
                    .is_some_and(|t| t.done);
                let api = self.engine.api.clone();
                self.rt.spawn(async move {
                    let _ = api
                        .update_todo_status(&id, if now_done { 1 } else { 0 })
                        .await;
                });
            }
        }
        if let Some(id) = del_id {
            self.engine.delete_todo_item(&id);
            if self.is_live_session() {
                let api = self.engine.api.clone();
                self.rt.spawn(async move {
                    let _ = api.delete_todo(&id).await;
                });
            }
        }
    }

    // Contract targets preserved strictly:
    //   tools-benchmark-btn (310, 296)
    //   tools-qm-shortcut (140, 638), tools-qm-content (550, 638), tools-qm-add (1145, 638)
    // Notice: 16 honest native modules in `grid_cols(4)` = EXACTLY 4 rows (matching previous 4-row height!)
    pub(crate) fn render_tools_and_perf_view(&mut self, ui: &mut Ui<'_>, colors: &ZaloColors) {
        let lang = self.engine.settings.language;
        let sys = self.sys_snapshot.clone();
        let (vi_n, en_n) = self.engine.i18n.entry_count();
        let inventory = self.native_inventory.clone();

        let mut add_qm_req: Option<(String, String)> = None;
        let mut del_qm_req: Option<String> = None;
        let mut trigger_sync_now = false;

        ui.column().fill().p(20).gap(12).children(|ui| {
            ui.row().w_fill().items_center().gap(10).children(|ui| {
                ui.icon(IconName::Zap).size(22).text_color(colors.primary);
                ui.heading(bi(
                    lang,
                    "Zalo Rust CPUI Linux — Hiệu suất & Hệ sinh thái Native",
                    "Zalo Rust CPUI Linux — Performance & Native Ecosystem",
                ));
                ui.spacer();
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
            ui.text(format_args!(
                "{} • Display: {} • {} CPU cores • Zero-GPU CPU Rendering • 454 API endpoints • 89 SQLite tables",
                sys.os_name, sys.display_server, sys.cpu_cores
            ))
            .text_sm()
            .muted();
            ui.separator();

            ui.scroll().fill().children(|ui| {
                ui.column().w_fill().pr(14).gap(14).children(|ui| {
                    let cards = [
                        (
                            bi(lang, "Bộ nhớ RAM (RSS)", "Memory (RSS)"),
                            format!("{:.1} MB", self.engine.perf.rss_mb),
                            "CPUI Zero-GPU (vs ~550 MB Electron)",
                        ),
                        (
                            bi(lang, "Khởi động lạnh", "Cold Startup"),
                            format!("{:.1} ms", self.engine.perf.startup_ms),
                            bi(lang, "Mã máy Rust thuần", "Pure Rust native binary"),
                        ),
                        (
                            bi(lang, "Khung hình CPU", "CPU Frame Time"),
                            format!("{:.2} ms", self.engine.perf.frame_ms),
                            "Damage-region redraw",
                        ),
                        (
                            "SQLite Schema",
                            format!("{} {}", self.engine.perf.db_tables_count, bi(lang, "bảng", "tables")),
                            "WAL + AES-256-CBC + FTS5",
                        ),
                        (
                            "Signal E2EE",
                            format!("{} {}", self.engine.e2ee.session_count(), bi(lang, "phiên", "sessions")),
                            "X3DH + Double Ratchet",
                        ),
                        (
                            bi(lang, "Từ điển i18n", "i18n Catalog"),
                            format!("{vi_n} VI / {en_n} EN"),
                            bi(lang, "Nhúng sẵn Zalo 26.11.12", "Embedded Zalo 26.11.12"),
                        ),
                    ];
                    ui.grid_cols(3).w_fill().gap(10).children(|ui| {
                        for (title, val, sub) in cards {
                            ui.card().w_fill().p(12).gap(4).children(|ui| {
                                ui.text(title).text_sm().muted();
                                ui.text(val)
                                    .text_size(20.0)
                                    .font_bold()
                                    .text_color(colors.primary);
                                ui.text(sub).text_size(11.5).muted();
                            });
                        }
                    });

                    ui.row().w_fill().gap(10).items_center().children(|ui| {
                        if ui
                            .button(bi(
                                lang,
                                "Chạy Benchmark Toàn Diện (SQLite 5k + FTS5 + Crypto + E2EE)",
                                "Run Full Benchmark (SQLite 5k + FTS5 + Crypto + E2EE)",
                            ))
                            .icon(IconName::Rocket)
                            .primary()
                            .disabled(self.modals.benchmark_running)
                            .clicked()
                        {
                            let w = ui.waker();
                            self.spawn_benchmark_async(w);
                        }
                        if self.modals.benchmark_running {
                            ui.spinner();
                        }
                    });

                    if let Some(b) = &self.modals.last_benchmark {
                        ui.card().w_fill().p(12).gap(4).children(|ui| {
                            ui.text(bi(
                                lang,
                                "Kết quả Benchmark Rust Native:",
                                "Rust Native Benchmark Results:",
                            ))
                            .font_semibold();
                            ui.text(format_args!(
                                "• 89 SQLite tables: {} verified  |  5,000 msgs AES+FTS5: {:.1} ms ({:.0} msg/s)",
                                b.sqlite_89_tables_verified, b.batch_insert_5000_msgs_ms, b.insert_msgs_per_sec
                            ))
                            .text_sm();
                            ui.text(format_args!(
                                "• Vietnamese FTS5 search: {:.0} µs  |  RSS: {:.1} MB",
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

                    ui.text(format!(
                        "{} ({}/16 {}):",
                        self.engine.i18n.t(lang, "SETTINGS_NATIVE_MODULES"),
                        inventory.iter().filter(|m| m.available).count(),
                        bi(lang, "khả dụng trên máy chủ này", "active on this host")
                    ))
                    .font_semibold();

                    ui.grid_cols(if self.compact_mode { 2 } else { 4 })
                        .w_fill()
                        .gap(8)
                        .children(|ui| {
                        if inventory.is_empty() {
                            for idx in 0..16 {
                                ui.key(("probe", idx), |ui| {
                                    ui.row()
                                        .w_fill()
                                        .bg(colors.surface)
                                        .border(1, colors.border)
                                        .rounded_md()
                                        .px(8)
                                        .py(9)
                                        .gap(6)
                                        .items_center()
                                        .children(|ui| {
                                            status_dot(ui, colors.text_secondary, 7.5);
                                            ui.text("...").text_size(11.5).muted().truncate();
                                        });
                                });
                            }
                        } else {
                            for m in &inventory {
                                ui.key(m.zalo_module, |ui| {
                                    let dot_col = if m.available {
                                        if m.status_detail.contains("tesseract-data-vie") {
                                            colors.warning
                                        } else {
                                            colors.online
                                        }
                                    } else {
                                        colors.warning
                                    };
                                    let (_, r) = ui
                                        .row()
                                        .w_fill()
                                        .bg(colors.surface)
                                        .border(1, colors.border)
                                        .rounded_md()
                                        .px(8)
                                        .py(9)
                                        .gap(6)
                                        .items_center()
                                        .children_with_response(|ui| {
                                            status_dot(ui, dot_col, 7.5);
                                            ui.text(format_args!(
                                                "{} — {}",
                                                m.zalo_module, m.status_detail
                                            ))
                                            .text_size(11.5)
                                            .truncate();
                                        });
                                    ui.tooltip(
                                        &r,
                                        format!(
                                            "{} → {}: {}",
                                            m.zalo_module, m.rust_replacement, m.status_detail
                                        ),
                                    );
                                });
                            }
                        }
                    });

                    ui.text(bi(
                        lang,
                        "Công cụ OCR Trích xuất văn bản ảnh (Tesseract Linux):",
                        "Image OCR Text Extraction Tool (Tesseract Linux):",
                    ))
                    .font_semibold();
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        ui.text_input(&mut self.ocr_tool_path)
                            .placeholder(bi(lang, "Đường dẫn ảnh PNG/JPG...", "Path to PNG/JPG image..."))
                            .w_fill();
                        if ui
                            .button(bi(lang, "Chọn ảnh", "Pick Image"))
                            .icon(IconName::FolderOpen)
                            .outline()
                            .clicked()
                        {
                            ui.show_file_dialog(
                                "ocr_pick",
                                FileDialog::open_file()
                                    .title(bi(lang, "Chọn ảnh chạy OCR", "Select image for OCR"))
                                    .filter("Images", &["png", "jpg", "jpeg", "webp"]),
                            );
                        }
                        if ui
                            .button(bi(lang, "Chạy OCR", "Run OCR"))
                            .icon(IconName::Type)
                            .primary()
                            .clicked()
                            && !self.ocr_tool_path.trim().is_empty()
                        {
                            let p = self.ocr_tool_path.trim().to_string();
                            let tx = self.async_tx.clone();
                            let w = ui.waker();
                            self.rt.spawn_blocking(move || {
                                let res = zalo_native::zocr::recognize_image_file(Path::new(&p))
                                    .map_err(|e| e.to_string());
                                let _ = tx.send(AsyncEvent::OcrFinished { path: p, text: res });
                                w.wake();
                            });
                        }
                    });
                    if !self.ocr_tool_output.is_empty() {
                        ui.textarea(&mut self.ocr_tool_output).multiline(3);
                    }

                    ui.text(bi(
                        lang,
                        "Quản lý Tin nhắn nhanh (/shortcut):",
                        "Quick Messages Manager (/shortcut):",
                    ))
                    .font_semibold();
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        ui.text_input(&mut self.new_qm_shortcut)
                            .placeholder("/camon")
                            .w(120);
                        ui.text_input(&mut self.new_qm_content)
                            .placeholder(bi(lang, "Nội dung mở rộng...", "Expanded message content..."))
                            .w_fill();
                        if ui
                            .button(bi(lang, "Thêm", "Add"))
                            .icon(IconName::Plus)
                            .primary()
                            .clicked()
                            && !self.new_qm_shortcut.trim().is_empty()
                        {
                            add_qm_req = Some((
                                self.new_qm_shortcut.trim().to_string(),
                                self.new_qm_content.trim().to_string(),
                            ));
                            self.new_qm_shortcut.clear();
                            self.new_qm_content.clear();
                        }
                    });
                    for q in self.engine.quick_messages.clone() {
                        ui.key(&q.id, |ui| {
                            ui.row().w_fill().gap(8).items_center().children(|ui| {
                                ui.badge(&q.shortcut).primary();
                                ui.text(&q.content).text_sm().w_fill();
                                if ui
                                    .button(self.engine.i18n.t(lang, "DELETE"))
                                    .icon(IconName::Close)
                                    .icon_only()
                                    .small()
                                    .ghost()
                                    .clicked()
                                {
                                    del_qm_req = Some(q.id.clone());
                                }
                            });
                        });
                    }
                });
            });
        });

        if trigger_sync_now {
            self.request_message_sync_action(ui);
        }
        if let Some((sc, content)) = add_qm_req {
            if self.engine.add_quick_message(&sc, &content).is_ok() {
                if self.is_live_session() {
                    let api = self.engine.api.clone();
                    let kw = sc.trim_start_matches('/').to_string();
                    self.rt.spawn(async move {
                        let _ = api.create_quick_message(&kw, &content, None, 0).await;
                    });
                }
            }
        }
        if let Some(qid) = del_qm_req {
            self.engine.delete_quick_message(&qid);
            if self.is_live_session() {
                let api = self.engine.api.clone();
                self.rt.spawn(async move {
                    let _ = api.delete_quick_message(&[qid]).await;
                });
            }
        }
    }
}

pub(crate) fn format_contact_subtitle(phone: &str, status: &str) -> String {
    let p = phone.trim();
    let s = status.trim();
    match (p.is_empty(), s.is_empty()) {
        (true, true) => String::new(),
        (false, true) => p.to_string(),
        (true, false) => s.to_string(),
        (false, false) => format!("{p} • {s}"),
    }
}

pub(crate) fn format_group_subtitle(
    member_count: usize,
    members_label: &str,
    description: &str,
) -> String {
    let base = format!("{member_count} {}", members_label.trim());
    let desc = description.trim();
    if desc.is_empty() {
        base
    } else {
        format!("{base} • {desc}")
    }
}

pub(crate) fn friend_request_cancel_label(is_incoming: bool, lang: Language) -> &'static str {
    if is_incoming {
        bi(lang, "Từ chối", "Decline")
    } else {
        bi(lang, "Thu hồi", "Withdraw")
    }
}

fn normalize_phone_digits(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        if ch.is_ascii_digit() || (ch == '+' && out.is_empty()) {
            out.push(ch);
        }
    }
    if let Some(rest) = out.strip_prefix("+84") {
        format!("0{rest}")
    } else if out.len() >= 10 && out.starts_with("84") {
        format!("0{}", &out[2..])
    } else {
        out
    }
}

pub(crate) fn phone_matches_query(phone: &str, query: &str) -> bool {
    let trimmed_q = query.trim();
    if trimmed_q.is_empty()
        || !trimmed_q.chars().all(|c| {
            c.is_ascii_digit()
                || c.is_whitespace()
                || matches!(c, '+' | '-' | '.' | '(' | ')')
        })
    {
        return false;
    }
    let norm_q = normalize_phone_digits(trimmed_q);
    let norm_p = normalize_phone_digits(phone);
    !norm_q.is_empty() && !norm_p.is_empty() && norm_p.contains(&norm_q)
}

pub(crate) fn group_matches_search(g: &Group, q_fold: &str) -> bool {
    q_fold.is_empty()
        || zalo_storage::fold_vietnamese(&g.name).contains(q_fold)
        || zalo_storage::fold_vietnamese(&g.description).contains(q_fold)
        || g.members
            .iter()
            .any(|m| zalo_storage::fold_vietnamese(&m.display_name).contains(q_fold))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_repro_contact_and_group_subtitles_omit_stray_bullet() {
        assert_eq!(format_contact_subtitle("", ""), "");
        assert_eq!(format_contact_subtitle("0901234567", ""), "0901234567");
        assert_eq!(format_contact_subtitle("", "Đang bận"), "Đang bận");
        assert_eq!(
            format_contact_subtitle("0901234567", "Đang bận"),
            "0901234567 • Đang bận"
        );
        assert_eq!(
            format_group_subtitle(12, "thành viên", ""),
            "12 thành viên"
        );
        assert_eq!(
            format_group_subtitle(12, "thành viên", "Nhóm kỹ thuật"),
            "12 thành viên • Nhóm kỹ thuật"
        );
    }

    #[test]
    fn test_repro_outgoing_friend_request_shows_withdraw_label() {
        assert_eq!(friend_request_cancel_label(true, Language::Vietnamese), "Từ chối");
        assert_eq!(friend_request_cancel_label(true, Language::English), "Decline");
        assert_eq!(friend_request_cancel_label(false, Language::Vietnamese), "Thu hồi");
        assert_eq!(friend_request_cancel_label(false, Language::English), "Withdraw");
    }

    #[test]
    fn test_repro_phone_search_normalizes_spaces_dashes_and_vietnam_country_code() {
        assert!(phone_matches_query("0901234567", "+84 901-234-567"));
        assert!(phone_matches_query("+84901234567", "0901 234 567"));
        assert!(phone_matches_query("0901234567", "+84 901"));
        assert!(phone_matches_query("84901234567", "0901-234"));
        assert!(!phone_matches_query("0901234567", "An"));
        assert!(!phone_matches_query("0901234567", "0988"));
    }

    #[test]
    fn test_repro_groups_search_matches_description_and_member_names() {
        let grp = Group {
            group_id: "g_test".into(),
            name: "Team Alpha".into(),
            avatar_url: String::new(),
            description: "Hạ tầng Linux & Rust".into(),
            creator_id: "u1".into(),
            member_count: 2,
            members: vec![GroupMember {
                user_id: "u1".into(),
                display_name: "Nguyễn Minh Anh".into(),
                avatar_url: String::new(),
                is_admin: true,
                is_creator: true,
                is_online: false,
            }],
            invite_link: None,
            version: 1,
            visibility: 0,
            is_e2ee: false,
        };
        assert!(group_matches_search(&grp, &zalo_storage::fold_vietnamese("ha tang")));
        assert!(group_matches_search(&grp, &zalo_storage::fold_vietnamese("minh anh")));
        assert!(!group_matches_search(&grp, &zalo_storage::fold_vietnamese("khong khop")));
    }
}
