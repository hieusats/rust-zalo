//! Authentic Zalo PC Demo Workspace seeder for offline exploration, full-feature verification,
//! and live E2EE / Poll / Todo / OCR / Search demonstrations on Linux.

use chrono::Utc;
use std::path::Path;

use zalo_e2ee::E2eeEngine;
use zalo_protocol::constants::msg_type;
use zalo_protocol::models::*;
use zalo_storage::{StoredE2eeIdentity, StoredE2eePreKey, StoredE2eeSignedPreKey, ZaloStorage};

pub struct SeededDemo {
    pub profile: UserProfile,
    pub labels: Vec<ConvLabel>,
    pub friends: Vec<Friend>,
    pub friend_requests: Vec<FriendRequest>,
    pub groups: Vec<Group>,
    pub conversations: Vec<Conversation>,
    pub messages: Vec<Message>,
    pub todos: Vec<TodoItem>,
    pub quick_messages: Vec<QuickMessage>,
    pub board_topics: Vec<BoardTopic>,
}

pub fn seed_demo_workspace(
    storage: &ZaloStorage,
    e2ee: &mut E2eeEngine,
    data_dir: &Path,
) -> anyhow::Result<SeededDemo> {
    let now = Utc::now().timestamp_millis();
    let me = UserProfile {
        uid: "me_linux_01".into(),
        display_name: "Hiếu Nguyễn".into(),
        zalo_name: "hieusats".into(),
        phone: "+84 901 234 567".into(),
        avatar_url: String::new(),
        cover_url: String::new(),
        status_text: "Đang chạy Zalo Rust Native trên Linux 🐧⚡".into(),
        gender: 1,
        dob: "1998-05-12".into(),
        is_online: true,
        last_seen_ms: now,
    };

    let _ = storage.save_e2ee_identity(&StoredE2eeIdentity {
        user_id: e2ee.local_uid.clone(),
        identity_id: format!("{}:{}", e2ee.local_uid, zalo_e2ee::DEVICE_PC),
        registration_id: e2ee.identity.registration_id,
        public_key: e2ee.identity.dh_identity.public.to_vec(),
        private_key: e2ee.identity.dh_identity.private.to_vec(),
    });
    let _ = storage.save_e2ee_signed_prekey(
        &e2ee.local_uid,
        &StoredE2eeSignedPreKey {
            signed_prekey_id: e2ee.signed_pre_key_id,
            public_key: e2ee.signed_pre_key.public.to_vec(),
            private_key: e2ee.signed_pre_key.private.to_vec(),
            signature: e2ee.signed_pre_key_sig.to_vec(),
        },
    );
    let stored_pks: Vec<StoredE2eePreKey> = e2ee
        .pre_keys
        .iter()
        .map(|(&id, kp)| StoredE2eePreKey {
            prekey_id: id,
            public_key: kp.public.to_vec(),
            private_key: kp.private.to_vec(),
        })
        .collect();
    let _ = storage.save_e2ee_prekeys(&e2ee.local_uid, &stored_pks);

    if !e2ee.sessions.contains_key("u_minh_anh") {
        let peer_e2ee = E2eeEngine::new("u_minh_anh");
        let peer_bundle = peer_e2ee.public_bundle(Some(1));
        let _ = e2ee.establish_session("u_minh_anh", &peer_bundle);
    }
    if let Some(sess) = e2ee.sessions.get("u_minh_anh") {
        let _ = storage.save_e2ee_session("u_minh_anh", &sess.to_proto_bytes());
    }

    // Create a crisp sample PNG image on disk for Photo Viewer & OCR testing
    let sample_img_path = data_dir.join("media").join("zalo_rust_arch.png");
    if let Some(p) = sample_img_path.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    if !sample_img_path.exists() {
        if let Ok(png) = generate_demo_card_png() {
            let _ = std::fs::write(&sample_img_path, png);
        }
    }

    let labels = vec![
        ConvLabel { id: 1, name: "Công việc".into(), color_rgb: [0x00, 0x68, 0xff] },
        ConvLabel { id: 2, name: "Khách hàng".into(), color_rgb: [0xef, 0x44, 0x44] },
        ConvLabel { id: 3, name: "Gia đình".into(), color_rgb: [0x22, 0xc5, 0x5e] },
        ConvLabel { id: 4, name: "Bạn bè".into(), color_rgb: [0xf5, 0x9e, 0x0b] },
    ];
    for l in &labels {
        let _ = storage.upsert_label(l);
    }

    let friends = vec![
        Friend {
            user_id: "u_minh_anh".into(),
            display_name: "Nguyễn Minh Anh".into(),
            alias: None,
            phone: "0912345678".into(),
            avatar_url: String::new(),
            status_text: "Design Systems & UX".into(),
            is_online: true,
            last_online_ms: now,
            is_close_friend: true,
            is_blocked: false,
        },
        Friend {
            user_id: "u_quoc_bao".into(),
            display_name: "Trần Quốc Bảo".into(),
            alias: Some("Bảo Backend".into()),
            phone: "0987654321".into(),
            avatar_url: String::new(),
            status_text: "Rust / Kernel / Wayland".into(),
            is_online: true,
            last_online_ms: now - 30_000,
            is_close_friend: true,
            is_blocked: false,
        },
        Friend {
            user_id: "u_thao_vy".into(),
            display_name: "Phạm Thảo Vy".into(),
            alias: None,
            phone: "0909888777".into(),
            avatar_url: String::new(),
            status_text: "Product Manager".into(),
            is_online: false,
            last_online_ms: now - 1_200_000,
            is_close_friend: false,
            is_blocked: false,
        },
        Friend {
            user_id: "u_duc_huy".into(),
            display_name: "Lê Đức Huy".into(),
            alias: None,
            phone: "0933445566".into(),
            avatar_url: String::new(),
            status_text: "Security & E2EE Researcher".into(),
            is_online: true,
            last_online_ms: now,
            is_close_friend: false,
            is_blocked: false,
        },
        Friend {
            user_id: "oa_zalopay".into(),
            display_name: "ZaloPay Official".into(),
            alias: None,
            phone: "1900545436".into(),
            avatar_url: String::new(),
            status_text: "Tài khoản chính thức ZaloPay".into(),
            is_online: true,
            last_online_ms: now,
            is_close_friend: false,
            is_blocked: false,
        },
        Friend {
            user_id: "oa_zalocloud".into(),
            display_name: "Zalo Cloud Official".into(),
            alias: None,
            phone: String::new(),
            avatar_url: String::new(),
            status_text: "Đồng bộ & lưu trữ đám mây Zalo".into(),
            is_online: true,
            last_online_ms: now,
            is_close_friend: false,
            is_blocked: false,
        },
    ];
    for f in &friends {
        let _ = storage.upsert_friend(f);
        if f.user_id.starts_with("oa_") {
            let _ = storage.set_friend_is_oa(&f.user_id, true);
        }
    }

    let friend_requests = vec![FriendRequest {
        user_id: "u_hoang_nam".into(),
        display_name: "Đỗ Hoàng Nam".into(),
        avatar_url: String::new(),
        message: "Chào bạn, mình thấy bạn trong nhóm Rust Việt Nam, kết bạn nhé!".into(),
        created_ms: now - 3_600_000,
        is_incoming: true,
    }];
    for req in &friend_requests {
        let _ = storage.upsert_friend_request(req);
    }

    let groups = vec![
        Group {
            group_id: "g_rust_linux".into(),
            name: "Rust Linux Core Team".into(),
            avatar_url: String::new(),
            description: "Xây dựng ứng dụng desktop native hiệu suất cao trên Linux".into(),
            creator_id: me.uid.clone(),
            member_count: 5,
            members: vec![
                GroupMember { user_id: me.uid.clone(), display_name: me.display_name.clone(), avatar_url: String::new(), is_admin: true, is_creator: true, is_online: true },
                GroupMember { user_id: "u_minh_anh".into(), display_name: "Nguyễn Minh Anh".into(), avatar_url: String::new(), is_admin: true, is_creator: false, is_online: true },
                GroupMember { user_id: "u_quoc_bao".into(), display_name: "Trần Quốc Bảo".into(), avatar_url: String::new(), is_admin: false, is_creator: false, is_online: true },
                GroupMember { user_id: "u_thao_vy".into(), display_name: "Phạm Thảo Vy".into(), avatar_url: String::new(), is_admin: false, is_creator: false, is_online: false },
                GroupMember { user_id: "u_duc_huy".into(), display_name: "Lê Đức Huy".into(), avatar_url: String::new(), is_admin: false, is_creator: false, is_online: true },
            ],
            invite_link: Some("https://zalo.me/g/rustlinux26".into()),
            is_e2ee: false,
            version: 12,
            visibility: 0,
        },
        Group {
            group_id: "g_devops".into(),
            name: "Release 26.11.12 Linux".into(),
            avatar_url: String::new(),
            description: "Theo dõi build, hiệu suất RAM/FPS và kiểm thử Linux".into(),
            creator_id: "u_quoc_bao".into(),
            member_count: 3,
            members: vec![
                GroupMember { user_id: me.uid.clone(), display_name: me.display_name.clone(), avatar_url: String::new(), is_admin: false, is_creator: false, is_online: true },
                GroupMember { user_id: "u_quoc_bao".into(), display_name: "Trần Quốc Bảo".into(), avatar_url: String::new(), is_admin: true, is_creator: true, is_online: true },
                GroupMember { user_id: "u_duc_huy".into(), display_name: "Lê Đức Huy".into(), avatar_url: String::new(), is_admin: false, is_creator: false, is_online: true },
            ],
            invite_link: Some("https://zalo.me/g/release2611".into()),
            is_e2ee: false,
            version: 5,
            visibility: 0,
        },
    ];
    for g in &groups {
        let _ = storage.upsert_group(g);
    }

    let conversations = vec![
        Conversation {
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
            last_message_preview: "Ghi chú kiến trúc Rust Zalo 26.11.12".into(),
            last_message_sender: "Bạn".into(),
            last_message_time_ms: now - 120_000,
            pinned_msg_id: Some("demo_cloud_1".into()),
            typing_users: vec![],
            draft_text: String::new(),
            auto_delete_ttl_secs: 0,
        },
        Conversation {
            id: "g_rust_linux".into(),
            title: "Rust Linux Core Team".into(),
            avatar_url: String::new(),
            is_group: true,
            is_cloud: false,
            is_online: true,
            pinned: true,
            muted: false,
            archived: false,
            e2ee_enabled: false,
            unread_count: 3,
            label_id: Some(1),
            last_message_preview: "Bình chọn: Ưu tiên tối ưu tiếp theo trên Linux?".into(),
            last_message_sender: "Trần Quốc Bảo".into(),
            last_message_time_ms: now - 45_000,
            pinned_msg_id: Some("demo_grp_1".into()),
            typing_users: vec![],
            draft_text: String::new(),
            auto_delete_ttl_secs: 0,
        },
        Conversation {
            id: "u_minh_anh".into(),
            title: "Nguyễn Minh Anh".into(),
            avatar_url: String::new(),
            is_group: false,
            is_cloud: false,
            is_online: true,
            pinned: false,
            muted: false,
            archived: false,
            e2ee_enabled: true,
            unread_count: 1,
            label_id: Some(1),
            last_message_preview: "Mã hóa đầu cuối Signal Protocol chạy siêu nhanh! 🔒".into(),
            last_message_sender: "Nguyễn Minh Anh".into(),
            last_message_time_ms: now - 180_000,
            pinned_msg_id: None,
            typing_users: vec![],
            draft_text: String::new(),
            auto_delete_ttl_secs: 0,
        },
        Conversation {
            id: "u_quoc_bao".into(),
            title: "Bảo Backend".into(),
            avatar_url: String::new(),
            is_group: false,
            is_cloud: false,
            is_online: true,
            pinned: false,
            muted: false,
            archived: false,
            e2ee_enabled: false,
            unread_count: 0,
            label_id: Some(1),
            last_message_preview: "Đã verify AES-256-CBC + WebSocket AES-GCM-16B-IV!".into(),
            last_message_sender: "Bảo Backend".into(),
            last_message_time_ms: now - 900_000,
            pinned_msg_id: None,
            typing_users: vec![],
            draft_text: String::new(),
            auto_delete_ttl_secs: 0,
        },
        Conversation {
            id: "u_thao_vy".into(),
            title: "Phạm Thảo Vy".into(),
            avatar_url: String::new(),
            is_group: false,
            is_cloud: false,
            is_online: false,
            pinned: false,
            muted: true,
            archived: false,
            e2ee_enabled: false,
            unread_count: 0,
            label_id: Some(2),
            last_message_preview: "Cập nhật checklist UX cho phiên bản 26.11.12 nhé".into(),
            last_message_sender: "Phạm Thảo Vy".into(),
            last_message_time_ms: now - 3_600_000,
            pinned_msg_id: None,
            typing_users: vec![],
            draft_text: String::new(),
            auto_delete_ttl_secs: 0,
        },
        Conversation {
            id: "g_devops".into(),
            title: "Release 26.11.12 Linux".into(),
            avatar_url: String::new(),
            is_group: true,
            is_cloud: false,
            is_online: true,
            pinned: false,
            muted: false,
            archived: false,
            e2ee_enabled: false,
            unread_count: 0,
            label_id: Some(1),
            last_message_preview: "RAM ~45MB thay vì 550MB Electron, khởi động <100ms!".into(),
            last_message_sender: "Lê Đức Huy".into(),
            last_message_time_ms: now - 7_200_000,
            pinned_msg_id: None,
            typing_users: vec![],
            draft_text: String::new(),
            auto_delete_ttl_secs: 0,
        },
    ];
    for c in &conversations {
        let _ = storage.upsert_conversation(c);
        let mut meta = ConversationMeta::default();
        if let Some(ref pid) = c.pinned_msg_id {
            meta.pinned_msg_ids.push(pid.clone());
        }
        if let Some(lid) = c.label_id {
            meta.label_ids.push(lid);
        }
        let _ = storage.save_conversation_meta(&c.id, &meta);
    }

    let messages = vec![
        // Rust Linux Core Team messages (rich mix: text, quote, photo with OCR, file, poll!)
        Message {
            msg_id: "demo_grp_1".into(),
            cli_msg_id: "c_grp_1".into(),
            conv_id: "g_rust_linux".into(),
            from_uid: "u_quoc_bao".into(),
            sender_name: "Trần Quốc Bảo".into(),
            msg_type: msg_type::TEXT,
            content: "Chào cả team! Bản viết lại toàn bộ Zalo PC 26.11.12 bằng Rust cho Linux đã hoàn tất đầy đủ 89 bảng SQLite, FTS5 tiếng Việt không dấu, Signal E2EE và giao thức mã hóa live Zalo!".into(),
            timestamp_ms: now - 600_000,
            status: msg_type::STATUS_SEEN,
            is_outgoing: false,
            is_recalled: false,
            is_starred: true,
            is_pinned: true,
            e2ee_status: 0,
            quote: None,
            mentions: vec![],
            reactions: vec![
                Reaction { msg_id: "demo_grp_1".into(), user_id: "u_minh_anh".into(), icon: "❤️".into(), count: 3 },
                Reaction { msg_id: "demo_grp_1".into(), user_id: "u_duc_huy".into(), icon: "👍".into(), count: 2 },
            ],
            attachment: None,
            poll: None,
            sticker_id: None,
            ttl_secs: 0,
        },
        Message {
            msg_id: "demo_grp_2".into(),
            cli_msg_id: "c_grp_2".into(),
            conv_id: "g_rust_linux".into(),
            from_uid: me.uid.clone(),
            sender_name: me.display_name.clone(),
            msg_type: msg_type::TEXT,
            content: "Hiệu suất trên Wayland/X11 cực mượt — RAM giảm hơn 10x so với Electron và tìm kiếm FTS5 tiếng Việt mất dưới 1ms! 🚀".into(),
            timestamp_ms: now - 480_000,
            status: msg_type::STATUS_SEEN,
            is_outgoing: true,
            is_recalled: false,
            is_starred: false,
            is_pinned: false,
            e2ee_status: 0,
            quote: Some(QuoteRef {
                msg_id: "demo_grp_1".into(),
                cli_msg_id: "c_grp_1".into(),
                from_uid: "u_quoc_bao".into(),
                sender_name: "Trần Quốc Bảo".into(),
                preview: "Bản viết lại toàn bộ Zalo PC 26.11.12 bằng Rust cho Linux...".into(),
                msg_type: msg_type::TEXT,
                ts_ms: now - 600_000,
            }),
            mentions: vec![],
            reactions: vec![Reaction { msg_id: "demo_grp_2".into(), user_id: "u_quoc_bao".into(), icon: "🔥".into(), count: 2 }],
            attachment: None,
            poll: None,
            sticker_id: None,
            ttl_secs: 0,
        },
        Message {
            msg_id: "demo_grp_3".into(),
            cli_msg_id: "c_grp_3".into(),
            conv_id: "g_rust_linux".into(),
            from_uid: "u_minh_anh".into(),
            sender_name: "Nguyễn Minh Anh".into(),
            msg_type: msg_type::PHOTO,
            content: "Ảnh xem trước kiến trúc Zalo Rust Native (bấm vào ảnh để mở Photo Viewer / Zoom / OCR)".into(),
            timestamp_ms: now - 300_000,
            status: msg_type::STATUS_SEEN,
            is_outgoing: false,
            is_recalled: false,
            is_starred: false,
            is_pinned: false,
            e2ee_status: 0,
            quote: None,
            mentions: vec![],
            reactions: vec![],
            attachment: Some(Attachment {
                id: "att_arch_1".into(),
                name: "zalo_rust_arch.png".into(),
                mime_type: "image/png".into(),
                size_bytes: 18_420,
                url: None,
                thumb_url: None,
                local_path: Some(sample_img_path.to_string_lossy().to_string()),
                width: Some(480),
                height: Some(240),
                duration_secs: None,
                ocr_text: None,
                transfer_progress: Some(1.0),
                group_layout_id: None,
                id_in_group: None,
                total_item_in_group: None,
            }),
            poll: None,
            sticker_id: None,
            ttl_secs: 0,
        },
        Message {
            msg_id: "demo_grp_4".into(),
            cli_msg_id: "c_grp_4".into(),
            conv_id: "g_rust_linux".into(),
            from_uid: "u_duc_huy".into(),
            sender_name: "Lê Đức Huy".into(),
            msg_type: msg_type::FILE,
            content: "Tài liệu thiết kế giao thức mã hóa & benchmark hiệu suất".into(),
            timestamp_ms: now - 180_000,
            status: msg_type::STATUS_SEEN,
            is_outgoing: false,
            is_recalled: false,
            is_starred: false,
            is_pinned: false,
            e2ee_status: 0,
            quote: None,
            mentions: vec![],
            reactions: vec![],
            attachment: Some(Attachment {
                id: "att_doc_1".into(),
                name: "Zalo-26.11.12-Rust-Architecture.pdf".into(),
                mime_type: "application/pdf".into(),
                size_bytes: 2_458_624,
                url: None,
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
            ttl_secs: 0,
        },
        Message {
            msg_id: "demo_grp_4b".into(),
            cli_msg_id: "c_grp_4b".into(),
            conv_id: "g_rust_linux".into(),
            from_uid: "u_minh_anh".into(),
            sender_name: "Nguyễn Minh Anh".into(),
            msg_type: msg_type::VOICE,
            content: "Tin nhắn thoại — Demo PipeWire Audio 0:18".into(),
            timestamp_ms: now - 110_000,
            status: msg_type::STATUS_SEEN,
            is_outgoing: false,
            is_recalled: false,
            is_starred: false,
            is_pinned: false,
            e2ee_status: 0,
            quote: None,
            mentions: vec![],
            reactions: vec![],
            attachment: Some(Attachment {
                id: "att_voice_1".into(),
                name: "voice_note_018.opus".into(),
                mime_type: "audio/ogg".into(),
                size_bytes: 29_400,
                url: None,
                thumb_url: None,
                local_path: None,
                width: None,
                height: None,
                duration_secs: Some(18),
                ocr_text: None,
                transfer_progress: Some(1.0),
                group_layout_id: None,
                id_in_group: None,
                total_item_in_group: None,
            }),
            poll: None,
            sticker_id: None,
            ttl_secs: 0,
        },
        Message {
            msg_id: "demo_grp_4c".into(),
            cli_msg_id: "c_grp_4c".into(),
            conv_id: "g_rust_linux".into(),
            from_uid: me.uid.clone(),
            sender_name: me.display_name.clone(),
            msg_type: msg_type::LINK_CLIENT,
            content: "https://chat.zalo.me — Zalo Web & Desktop Protocol v697".into(),
            timestamp_ms: now - 80_000,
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
        },
        Message {
            msg_id: "demo_grp_5".into(),
            cli_msg_id: "c_grp_5".into(),
            conv_id: "g_rust_linux".into(),
            from_uid: "u_quoc_bao".into(),
            sender_name: "Trần Quốc Bảo".into(),
            msg_type: msg_type::POLL,
            content: "Bình chọn: Ưu tiên tối ưu tiếp theo trên Linux?".into(),
            timestamp_ms: now - 45_000,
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
            poll: Some(Poll {
                id: "poll_linux_1".into(),
                conv_id: "g_rust_linux".into(),
                question: "Ưu tiên tối ưu tiếp theo cho Zalo Rust Linux?".into(),
                creator_id: "u_quoc_bao".into(),
                creator_name: "Trần Quốc Bảo".into(),
                options: vec![
                    PollOption { id: "opt1".into(), text: "GStreamer WebRTC gọi Video 4K 60fps".into(), voter_ids: vec!["u_quoc_bao".into(), "u_minh_anh".into()] },
                    PollOption { id: "opt2".into(), text: "Tích hợp Hyprland / Wayland System Tray nâng cao".into(), voter_ids: vec!["u_duc_huy".into()] },
                    PollOption { id: "opt3".into(), text: "Đồng bộ ZCloud đa luồng siêu tốc".into(), voter_ids: vec!["u_thao_vy".into()] },
                ],
                allow_multi_choice: true,
                anonymous: false,
                closed: false,
                created_ms: now - 45_000,
                expire_ms: None,
            }),
            sticker_id: None,
            ttl_secs: 0,
        },
        // E2EE 1:1 conversation with Minh Anh
        Message {
            msg_id: "demo_e2ee_1".into(),
            cli_msg_id: "c_e2ee_1".into(),
            conv_id: "u_minh_anh".into(),
            from_uid: "u_minh_anh".into(),
            sender_name: "Nguyễn Minh Anh".into(),
            msg_type: msg_type::TEXT,
            content: "Hội thoại này đã bật mã hóa đầu cuối Signal Protocol (X3DH + Double Ratchet). Mọi tin nhắn gửi đi đều được mã hóa thật bằng Rust!".into(),
            timestamp_ms: now - 240_000,
            status: msg_type::STATUS_SEEN,
            is_outgoing: false,
            is_recalled: false,
            is_starred: false,
            is_pinned: false,
            e2ee_status: msg_type::E2EE,
            quote: None,
            mentions: vec![],
            reactions: vec![],
            attachment: None,
            poll: None,
            sticker_id: None,
            ttl_secs: 0,
        },
        Message {
            msg_id: "demo_e2ee_2".into(),
            cli_msg_id: "c_e2ee_2".into(),
            conv_id: "u_minh_anh".into(),
            from_uid: me.uid.clone(),
            sender_name: me.display_name.clone(),
            msg_type: msg_type::TEXT,
            content: "Quá tuyệt vời! Mình vừa xem Mã an toàn (Safety Number 60 chữ số) ở bảng Thông tin hội thoại bên phải 🔒".into(),
            timestamp_ms: now - 200_000,
            status: msg_type::STATUS_SEEN,
            is_outgoing: true,
            is_recalled: false,
            is_starred: false,
            is_pinned: false,
            e2ee_status: msg_type::E2EE,
            quote: None,
            mentions: vec![],
            reactions: vec![Reaction { msg_id: "demo_e2ee_2".into(), user_id: "u_minh_anh".into(), icon: "❤️".into(), count: 1 }],
            attachment: None,
            poll: None,
            sticker_id: None,
            ttl_secs: 0,
        },
        // Cloud of Me
        Message {
            msg_id: "demo_cloud_1".into(),
            cli_msg_id: "c_cloud_1".into(),
            conv_id: "cloud_of_me".into(),
            from_uid: me.uid.clone(),
            sender_name: "Bạn".into(),
            msg_type: msg_type::TEXT,
            content: "Ghi chú kiến trúc Rust Zalo 26.11.12:\n• 454 endpoints & live QR/Password ParamsEncryptor\n• WebSocket 4-byte LE + AES-GCM-16B-IV + zlib\n• 89 SQLite tables + WAL + AES-256-CBC field encryption\n• Vietnamese FTS5 search (<1ms)\n• 16 Linux native addons (OCR, FFmpeg, Wayland/X11, D-Bus)".into(),
            timestamp_ms: now - 120_000,
            status: msg_type::STATUS_SEEN,
            is_outgoing: true,
            is_recalled: false,
            is_starred: true,
            is_pinned: true,
            e2ee_status: 0,
            quote: None,
            mentions: vec![],
            reactions: vec![],
            attachment: None,
            poll: None,
            sticker_id: None,
            ttl_secs: 0,
        },
        // Bảo Backend
        Message {
            msg_id: "demo_bao_1".into(),
            cli_msg_id: "c_bao_1".into(),
            conv_id: "u_quoc_bao".into(),
            from_uid: "u_quoc_bao".into(),
            sender_name: "Bảo Backend".into(),
            msg_type: msg_type::TEXT,
            content: "Đã verify AES-256-CBC + WebSocket AES-GCM-16B-IV! Live getServerInfo và reqqr trả về HTTP 200 thành công ngay lần đầu.".into(),
            timestamp_ms: now - 900_000,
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
        },
    ];
    storage.upsert_messages_batch(&messages)?;

    let todos = vec![
        TodoItem {
            id: "todo_1".into(),
            title: "Kiểm thử đăng nhập QR live & Password V2 trên Linux".into(),
            description: "Xác nhận ParamsEncryptor + PasswordCipher khớp server wpa.zalo.me".into(),
            creator_id: me.uid.clone(),
            assignee_ids: vec![me.uid.clone(), "u_quoc_bao".into()],
            conv_id: Some("g_rust_linux".into()),
            due_ms: Some(now + 86_400_000),
            done: true,
            priority: 2,
            created_ms: now - 3_600_000,
        },
        TodoItem {
            id: "todo_2".into(),
            title: "Đo benchmark FTS5 tiếng Việt & bộ nhớ RSS < 80MB".into(),
            description: "Chạy bộ benchmark 5,000 tin nhắn + AES-GCM + Signal Double Ratchet".into(),
            creator_id: "u_minh_anh".into(),
            assignee_ids: vec![me.uid.clone()],
            conv_id: Some("g_rust_linux".into()),
            due_ms: Some(now + 172_800_000),
            done: false,
            priority: 1,
            created_ms: now - 1_800_000,
        },
        TodoItem {
            id: "todo_3".into(),
            title: "Cài đặt .desktop launcher & Wayland/X11 autostart".into(),
            description: "Tạo lối tắt ứng dụng Zalo Rust trong menu hệ thống Linux".into(),
            creator_id: me.uid.clone(),
            assignee_ids: vec![me.uid.clone()],
            conv_id: None,
            due_ms: Some(now + 259_200_000),
            done: false,
            priority: 0,
            created_ms: now - 900_000,
        },
    ];
    for t in &todos {
        let _ = storage.upsert_todo(t);
    }

    let quick_messages = vec![
        QuickMessage { id: "qm_1".into(), shortcut: "/chao".into(), content: "Chào bạn! Mình có thể hỗ trợ gì cho bạn hôm nay? 😊".into() },
        QuickMessage { id: "qm_2".into(), shortcut: "/ok".into(), content: "Đã nhận thông tin, mình sẽ xử lý ngay nhé! 👍".into() },
        QuickMessage { id: "qm_3".into(), shortcut: "/meet".into(), content: "Mình tạo cuộc gọi Zalo ngay bây giờ nhé, bạn sẵn sàng chưa?".into() },
    ];
    for q in &quick_messages {
        let _ = storage.upsert_quick_message(q);
    }

    let board_topics = vec![
        BoardTopic {
            id: "board_1".into(),
            conv_id: "g_rust_linux".into(),
            title: "Quy ước commit & hiệu suất Linux".into(),
            body: "Mọi truy vấn SQLite < 2ms, không block UI thread, bộ nhớ RSS tối ưu < 100MB.".into(),
            author_name: "Trần Quốc Bảo".into(),
            is_reminder: false,
            reminder_ms: None,
            created_ms: now - 86_400_000,
        },
        BoardTopic {
            id: "board_2".into(),
            conv_id: "g_rust_linux".into(),
            title: "Nhắc hẹn: Review bản Release 26.11.12".into(),
            body: "Kiểm tra ảnh chụp màn hình Xvfb, OCR tiếng Việt và E2EE Safety Number.".into(),
            author_name: "Nguyễn Minh Anh".into(),
            is_reminder: true,
            reminder_ms: Some(now + 43_200_000),
            created_ms: now - 7_200_000,
        },
    ];
    for topic in &board_topics {
        let _ = storage.upsert_board_topic(topic);
    }

    Ok(SeededDemo {
        profile: me,
        labels,
        friends,
        friend_requests,
        groups,
        conversations,
        messages,
        todos,
        quick_messages,
        board_topics,
    })
}

/// Generate a crisp 480x240 Zalo Rust architecture card PNG with high-contrast bitmap text
/// (`ZALO RUST LINUX`) so both the Photo Viewer AND Tesseract OCR demonstrate real extraction.
fn generate_demo_card_png() -> anyhow::Result<Vec<u8>> {
    let (w, h) = (480u32, 240u32);
    let mut rgba = vec![0u8; (w * h * 4) as usize];
    for y in 0..h {
        for x in 0..w {
            let idx = ((y * w + x) * 4) as usize;
            let fx = x as f32 / w as f32;
            let fy = y as f32 / h as f32;
            let in_white_band = x >= 32 && x < w - 32 && y >= 56 && y < h - 56;
            if in_white_band {
                rgba[idx] = 255;
                rgba[idx + 1] = 255;
                rgba[idx + 2] = 255;
                rgba[idx + 3] = 255;
            } else {
                rgba[idx] = (0.0 + fx * 20.0) as u8;
                rgba[idx + 1] = (88.0 + (1.0 - fy) * 40.0) as u8;
                rgba[idx + 2] = 255;
                rgba[idx + 3] = 255;
            }
        }
    }
    draw_bitmap_text(&mut rgba, w, h, 52, 82, 4, "ZALO RUST", [0x08, 0x1B, 0x3A]);
    draw_bitmap_text(&mut rgba, w, h, 52, 132, 4, "LINUX 26", [0x00, 0x68, 0xFF]);
    zalo_native::zimage::encode_rgba_to_png(w, h, &rgba)
}

fn draw_bitmap_text(
    rgba: &mut [u8],
    w: u32,
    h: u32,
    start_x: u32,
    start_y: u32,
    scale: u32,
    text: &str,
    color: [u8; 3],
) {
    let mut cx = start_x;
    for ch in text.chars() {
        let rows = glyph_5x7(ch);
        for (ry, bits) in rows.iter().enumerate() {
            for rx in 0..5u32 {
                if (bits >> (4 - rx)) & 1 == 1 {
                    for sy in 0..scale {
                        for sx in 0..scale {
                            let px = cx + rx * scale + sx;
                            let py = start_y + (ry as u32) * scale + sy;
                            if px < w && py < h {
                                let idx = ((py * w + px) * 4) as usize;
                                rgba[idx] = color[0];
                                rgba[idx + 1] = color[1];
                                rgba[idx + 2] = color[2];
                                rgba[idx + 3] = 255;
                            }
                        }
                    }
                }
            }
        }
        cx += 6 * scale + 2;
    }
}

fn glyph_5x7(c: char) -> [u8; 7] {
    match c {
        'Z' => [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111],
        'A' => [0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001],
        'L' => [0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111],
        'O' => [0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110],
        'R' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001],
        'U' => [0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110],
        'S' => [0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110],
        'T' => [0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100],
        'I' => [0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b11111],
        'N' => [0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001],
        'X' => [0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001],
        '2' => [0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111],
        '6' => [0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110],
        _ => [0; 7],
    }
}
