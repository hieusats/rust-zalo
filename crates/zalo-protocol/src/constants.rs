//! Zalo PC 26.11.12 protocol constants & enums recovered from app.asar.

/// Message types (numeric msgType enum)
pub mod msg_type {
    pub const TEXT: i32 = 1;
    pub const PHOTO: i32 = 2;
    pub const VOICE: i32 = 3;
    pub const STICKER: i32 = 4;
    pub const DOODLE: i32 = 5;
    pub const CONTACT: i32 = 6;
    pub const GIF: i32 = 7;
    pub const PHOTO_2: i32 = 11;
    pub const STICKER_2: i32 = 13;
    pub const LOCATION: i32 = 17;
    pub const VIDEO: i32 = 18;
    pub const FILE: i32 = 19;
    pub const UNDO: i32 = 20;
    pub const OA: i32 = 21;
    pub const FOLDER: i32 = 23;
    pub const ECARD: i32 = 25;
    pub const POLL: i32 = 26;
    pub const ZINSTANT_OLD: i32 = 27;
    pub const ZINSTANT: i32 = 52;
    pub const ZINSTANT_V2: i32 = 53;
    pub const AI_STICKER: i32 = 401;
    pub const FSS_STICKER: i32 = 402;
    pub const NATIVE_STICKER: i32 = 403;
    pub const PHOTO_STICKER: i32 = 404;
    pub const CALL: i32 = 601;
    pub const STICKER_SET: i32 = 602;
    pub const LINK_CLIENT: i32 = 1805;
    pub const STICKER_GROUP: i32 = 2502;
    pub const PHOTO_GROUP: i32 = 2503;
    pub const FRIEND_SENT_REQUEST: i32 = 2504;
    pub const SUGGEST_IN_CHAT: i32 = 2505;
    pub const TODO: i32 = 2506;
    pub const TODO_DONE: i32 = 2507;
    pub const KICK_GROUP: i32 = 2508;
    pub const DISBAND_GROUP: i32 = 2509;
    pub const SYNCING: i32 = 2510;
    pub const SYNCING_OUT_OF_RANGE: i32 = 2511;
    pub const DELETE: i32 = 2001;
    pub const VANISH: i32 = -28;

    // Delivery / read status
    pub const STATUS_SENT: i32 = 1;
    pub const STATUS_DELIVERED: i32 = 2;
    pub const STATUS_SEEN: i32 = 3;
    pub const STATUS_READ: i32 = 4;
    pub const STATUS_AFTER_READ: i32 = 5;
    pub const STATUS_LOCAL: i32 = 10;
    pub const STATUS_FAIL: i32 = 1017;

    // E2EE status
    pub const E2EE: i32 = 3;
    pub const E2EE_FAILED: i32 = 3001;
    pub const E2EE_WAIT: i32 = 3002;
    pub const E2EE_CHANGE_DEVICE: i32 = 3003;
    pub const E2EE_PENDING: i32 = 3004;
    pub const E2EE_REPLACE_WAITING: i32 = 3005;
    pub const E2EE_DUPLICATED: i32 = 3006;
    pub const E2EE_UNDO: i32 = 3007;
    pub const E2EE_PRELOAD: i32 = 3008;

    /// Map authentic Zalo wire `msgType` strings (or numeric strings) to numeric `msg_type` codes.
    pub fn from_wire_str(s: &str) -> i32 {
        match s.trim() {
            "webchat" => TEXT,
            "chat.photo" => PHOTO,
            "chat.voice" => VOICE,
            "chat.sticker" => STICKER,
            "chat.doodle" => DOODLE,
            "chat.recommended" => CONTACT,
            "chat.gif" => GIF,
            "chat.location.new" => LOCATION,
            "chat.video.msg" => VIDEO,
            "share.file" => FILE,
            "chat.undo" => UNDO,
            "chat.list.action" => OA,
            "chat.ecard" => ECARD,
            "group.poll" => POLL,
            "chat.webcontent" => ZINSTANT,
            "chat.webcontent.v2" => ZINSTANT_V2,
            "chat.todo" => TODO,
            "chat.delete" | "chat.delete.everyone" => DELETE,
            "chat.e2ee.replace" => E2EE_REPLACE_WAITING,
            "chat.vanish" => VANISH,
            other => other.parse::<i32>().unwrap_or(TEXT),
        }
    }

    /// Parse `msgType` from a JSON value (either numeric or authentic Zalo wire string).
    pub fn from_json_value(v: &serde_json::Value) -> i32 {
        if let Some(n) = v.as_i64() {
            n as i32
        } else if let Some(s) = v.as_str() {
            from_wire_str(s)
        } else {
            TEXT
        }
    }
}

/// CLI message types (cliMsgType)
pub mod cli_msg_type {
    pub const TEXT: i32 = 1;
    pub const VOICE: i32 = 31;
    pub const PHOTO: i32 = 32;
    pub const STICKER: i32 = 36;
    pub const DOODLE: i32 = 37;
    pub const CONTACT: i32 = 38;
    pub const LINK: i32 = 40;
    pub const LOCATION: i32 = 43;
    pub const VIDEO: i32 = 44;
    pub const UNDO: i32 = 45;
    pub const FILE: i32 = 46;
    pub const GIF: i32 = 49;
    pub const ZINSTANT_V1: i32 = 52;
    pub const ZINSTANT_V2: i32 = 61;

    /// Convert a numeric `msg_type` to its corresponding `cliMsgType`.
    pub fn from_msg_type(mt: i32) -> i32 {
        use super::msg_type;
        match mt {
            msg_type::TEXT => TEXT,
            msg_type::VOICE => VOICE,
            msg_type::PHOTO | msg_type::PHOTO_2 => PHOTO,
            msg_type::STICKER | msg_type::STICKER_2 => STICKER,
            msg_type::DOODLE => DOODLE,
            msg_type::CONTACT => CONTACT,
            msg_type::LINK_CLIENT => LINK,
            msg_type::LOCATION => LOCATION,
            msg_type::VIDEO => VIDEO,
            msg_type::UNDO => UNDO,
            msg_type::FILE => FILE,
            msg_type::GIF => GIF,
            msg_type::ZINSTANT => ZINSTANT_V1,
            msg_type::ZINSTANT_V2 => ZINSTANT_V2,
            _ => TEXT,
        }
    }
}

/// Forward message types
pub mod forward_type {
    pub const FILE: i32 = 1;
    pub const PHOTO: i32 = 2;
    pub const VOICE: i32 = 3;
    pub const GIF: i32 = 4;
    pub const VIDEO: i32 = 5;
    pub const CONTACT: i32 = 6;
    pub const LOCATION: i32 = 7;
    pub const TEXT: i32 = 8;
    pub const STICKER: i32 = 9;
    pub const LINK: i32 = 10;
    pub const GROUP_PHOTO: i32 = 11;
}

/// Realtime WebSocket commands (SignalCommands enum)
pub mod signal_cmd {
    pub const AUTHEN: i32 = 1;
    pub const PING: i32 = 2;
    pub const PING_ACTIVE: i32 = 4;
    pub const PUSH_MSG_1_1: i32 = 501;
    pub const PUSH_STATUS_1_1: i32 = 502;
    pub const CLEAR_UNREADS_1_1: i32 = 504;
    pub const PULL_MSG_1_1: i32 = 510;
    pub const PULL_MSG_GROUP: i32 = 511;
    pub const RECEIVE_GROUP_OFFLINE: i32 = 514;
    pub const SESSION_OFFLINE: i32 = 516;
    pub const SESSION_OFFLINE_WEB: i32 = 517;
    pub const OFFLINE_ACK_ONE_ONE: i32 = 518;
    pub const OFFLINE_ACK_GROUP: i32 = 519;
    pub const PUSH_MSG_GROUP: i32 = 521;
    pub const PUSH_STATUS_GROUP: i32 = 522;
    pub const CLEAR_UNREADS_GROUP: i32 = 524;
    pub const PUSH_LIST_INTERACTIVE_FILE: i32 = 530;
    pub const VERIFY_MSG: i32 = 532;
    pub const HAS_MSG: i32 = 533;
    pub const PUSH_MISS_MSG: i32 = 534;
    pub const PUSH_MISS_E2EE: i32 = 535;
    pub const SUBMIT_INTERACTIVE_FILE: i32 = 536;
    pub const PULL_LIST_INTERACTIVE_FILE: i32 = 537;
    pub const E2EE_SUBMIT_BUNDLE: i32 = 540;
    pub const E2EE_GET_BUNDLE: i32 = 541;
    pub const E2EE_SUBMIT_PREKEYS: i32 = 542;
    pub const E2EE_INIT_SESSION: i32 = 543;
    pub const E2EE_ACK_INIT_SESSION: i32 = 544;
    pub const E2EE_DONE_PROCESS_SESSION: i32 = 545;
    pub const E2EE_ACK_GROUP_SESSIONS_STALE: i32 = 546;
    pub const E2EE_DELETE_KEY: i32 = 547;
    pub const E2EE_NOTIFY_DELETE_KEY: i32 = 548;
    pub const E2EE_REQUEST_PREKEYS: i32 = 549;
    pub const E2EE_SUBDEVICE_UNSUPPORT: i32 = 550;
    pub const E2EE_RECEIVE_ONEONE: i32 = 551;
    pub const E2EE_RECEIVE_GROUP: i32 = 552;
    pub const E2EE_DELIVER_SEEN_ONEONE: i32 = 553;
    pub const E2EE_DELIVER_SEEN_GROUP: i32 = 554;
    pub const E2EE_DELETE_QUEUE_ACK_ONEONE: i32 = 557;
    pub const E2EE_DELETE_QUEUE_ACK_GROUP: i32 = 558;
    pub const E2EE_ACK_PROCESS_INIT_GROUP_FAILED: i32 = 559;
    pub const E2EE_CHECK_COMPATIBLE: i32 = 560;
    pub const E2EE_INIT_SESSION_GROUP: i32 = 561;
    pub const E2EE_CHECK_COMPATIBLE_GROUP: i32 = 562;
    pub const E2EE_GET_LIST_USER_E2EE: i32 = 563;
    pub const E2EE_GET_KEY_ID: i32 = 564;
    pub const GET_MSG: i32 = 570;
    pub const PRELOAD: i32 = 571;
    pub const GET_STATUS_MSG: i32 = 575;
    pub const GET_STATUS_MSG_GROUP: i32 = 576;
    pub const GET_LAST_DELIVER_SEEN: i32 = 577;
    pub const GET_LAST_SEEN_CHAT_CONTAINER: i32 = 578;
    pub const E2EE_DISABLE: i32 = 580;
    pub const E2EE_ENABLE: i32 = 581;
    pub const E2EE_DOWNGRADE_GROUP: i32 = 582;
    pub const SYNC_MESSAGE_REQUEST: i32 = 590;
    pub const SYNC_MESSAGE_ACK_DELETE: i32 = 591;
    pub const SYNC_MESSAGE_REQUEST_MOBILE_WAKE_UP: i32 = 592;
    pub const CTRL_TESTING: i32 = 600;
    pub const CTRL_PUSH_CTRL: i32 = 601;
    pub const CTRL_ACTION: i32 = 602;
    pub const CTRL_PULL_CTRL: i32 = 603;
    pub const CTRL_PULL_VOIP: i32 = 604;
    pub const CTRL_PULL_REACT: i32 = 610;
    pub const CTRL_PULL_REACT_BIG_GR: i32 = 611;
    pub const CTRL_PUSH_REACT: i32 = 612;
    pub const CTRL_PUSH_CLEAR_REACT: i32 = 613;
    pub const CTRL_GET_LAST_SEEN_REACT: i32 = 614;
    pub const CLOUD_PUSH: i32 = 620;
    pub const CLOUD_NEED_VERIFY: i32 = 621;
    pub const CLOUD_DONE_MIGRATE: i32 = 623;
    pub const BACKUP_MSG_INIT: i32 = 630;
    pub const BACKUP_MSG_CREATE_SESSION: i32 = 631;
    pub const BACKUP_MSG_GET_METADATA: i32 = 632;
    pub const BACKUP_MSG_SIGNAL_RESTORE: i32 = 633;
    pub const BACKUP_MSG_GET_CONFIGS: i32 = 634;
    pub const GET_IN_APP_PAYMENT_LINK: i32 = 701;
    pub const GET_MEDIA_UPLOAD_URL: i32 = 800;
    pub const MAX_CONNECTION: i32 = 3000;
}

pub mod socket_sub_cmd {
    pub const KEEP_CONNECTION: i32 = 1;
    pub const DEFAULT: i32 = 1;
}

/// WebSocket payload encryption / compression mode (`encrypt` field in JSON envelope)
pub mod encrypt_type {
    /// Raw plaintext JSON (`H = 0`)
    pub const NONE: i32 = 0;
    /// Base64 + zlib inflate (`V = 1`)
    pub const COMPRESSED_BASE64: i32 = 1;
    /// URL-decode + Base64 + AES-GCM (16B IV + 16B AAD) + zlib inflate (`G = 2`)
    pub const AES_GCM_ZLIB: i32 = 2;
    /// URL-decode + Base64 + AES-GCM (16B IV + 16B AAD) raw UTF-8 (`j = 3`)
    pub const AES_GCM_RAW: i32 = 3;
}

/// Socket close & error codes
pub mod socket_err {
    pub const START: i32 = 1012;
    pub const TRY_AGAIN_LATER: i32 = 1013;
    pub const TLS_HANDSHAKE_FAIL: i32 = 1015;
    pub const NOT_AUTHENTICATED: i32 = 3000;
    pub const READ_MAX_CONNECTION: i32 = 3001;
    pub const NOT_FOUND_WORKER: i32 = 3002;
    pub const KICK_CONNECTION: i32 = 3003;
}

/// Login types
pub mod login_type {
    pub const PASSWORD: i64 = 1_789_550_805_582;
    pub const QR: i64 = 10_000_001;
    pub const FB: i64 = 10_000_002;
}

/// Client types & API version (recovered from bundle `iqBP` & `NDmK`)
pub mod client_type {
    pub const MACOS: i32 = 23;
    pub const WIN32: i32 = 24;
    pub const LINUX: i32 = 25;
    pub const OS_CODE_MACOS: i32 = 6;
    pub const OS_CODE_WINDOWS: i32 = 7;
    pub const OS_CODE_LINUX: i32 = 8;
    /// Web/Desktop API type (`zpw_type=30` for PC desktop client)
    pub const API_TYPE_DESKTOP: i32 = 30;
    pub const API_TYPE_EMBED: i32 = 31;
    /// Zalo PC 26.11.12 API version (`zpw_ver=697`)
    pub const CLIENT_VERSION: i32 = 697;
    pub const APP_VERSION: &str = "26.11.12";
    pub const PC_USER_AGENT: &str = "ZaloPC-linux-25v697";
    pub const ERR_KICKOUT: i32 = 600;
    pub const USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) ZaloPC/26.11.12 Chrome/126.0.0.0 Electron/31.0.0 Safari/537.36";
}

/// Settings tab IDs
pub mod settings_tab {
    pub const GENERALS: i32 = 2_480_100;
    pub const SECURITY: i32 = 2_480_200;
    pub const PRIVACY: i32 = 2_480_300;
    pub const SYNC: i32 = 2_480_400;
    pub const THEME: i32 = 2_480_500;
    pub const NOTIFICATIONS: i32 = 2_480_600;
    pub const MESSAGES: i32 = 2_480_700;
    pub const CALL: i32 = 2_480_800;
    pub const UTILITIES: i32 = 2_480_900;
}

/// Window size constants (SizeConstants)
pub mod window_size {
    pub const DEFAULT_WIDTH: u32 = 1220;
    pub const DEFAULT_HEIGHT: u32 = 760;
    pub const DEFAULT_MIN_WIDTH: u32 = 550;
    pub const DEFAULT_MIN_HEIGHT: u32 = 680;
    pub const DEFAULT_LOGIN_WIDTH: u32 = 420;
    pub const DEFAULT_LOGIN_HEIGHT: u32 = 644;
    pub const PHOTO_VIEWER_WIDTH: u32 = 1000;
    pub const PHOTO_VIEWER_HEIGHT: u32 = 850;
}

/// Zalo client limits recovered from `NDmK`
pub mod limits {
    pub const MAX_PHOTO_MB: u64 = 10;
    pub const MAX_FILE_MB: u64 = 300;
    pub const MAX_GIF_MB: u64 = 3;
    pub const MAX_FILES_PER_SEND: usize = 9;
    pub const RECALL_MAX_MS: i64 = 300_000; // 5 minutes
    pub const TYPING_TTL_SECS: u64 = 8;
    pub const LIMIT_MESSAGE_CHARS: usize = 2500;
    pub const THREAD_BREAK_MS: i64 = 1_800_000; // 30 minutes
    pub const AVATAR_SIZE: i32 = 160;
    pub const GROUPID_PREFIX: &str = "g";
    pub const SUPPORTED_PHOTOS: &[&str] = &["jpg", "png", "gif", "jpeg", "webp", "jxl"];
    pub const UNSUPPORTED_FILES: &[&str] = &["exe", "cmd", "bat", "com", "lnk", "vbs"];
}

/// Protocol keys recovered from `5NUA` (`ZPC_SECRET_VALUES`)
pub mod zsecure_keys {
    pub const PARAM_CIPHER_KEY: &str = "3FC4F0D2AB50057BCE0D90D9187A22B1";
    pub const PASSWORD_CIPHER_KEY: &str = "9fc5vEW3";
    pub const ZSAFE_STORAGE_KEY: &str = "afe75eea0d3c4bd9a65439a54eabc988";
    pub const CALL_V2_TRANSPORT_AES_KEY: &str = "yjAF9oqMWl6XfXYJn9mA7w==";
    pub const GEN_SERVICES_DECRYPT_AES_KEY: &str = "b419830e37258e92d57adcfb0c65920d";
    pub const ZLOG_MODULE_KEY: &str = "vOTH6sd9pNWjRriqCc7rDxs01lwHzfr3";
    pub const ZLOG_MODULE_IV: &str = "7eb5dbe084b7eedeef04e2622d46ba00";
}

/// Zalo Design Tokens recovered from `default-login-startup-main-startup.css`
pub mod design_tokens {
    // Brand blues
    pub const B10: [u8; 3] = [0xf0, 0xf7, 0xff];
    pub const B15: [u8; 3] = [0xe5, 0xf1, 0xff];
    pub const B20: [u8; 3] = [0xc7, 0xe0, 0xff];
    pub const B50: [u8; 3] = [0x33, 0x84, 0xff];
    pub const B55: [u8; 3] = [0x00, 0x68, 0xff]; // Zalo Primary Blue
    pub const B60: [u8; 3] = [0x00, 0x5a, 0xe0]; // Zalo Hover Blue
    pub const B80: [u8; 3] = [0x00, 0x37, 0x8a];

    // Light neutrals
    pub const N0: [u8; 3] = [0xff, 0xff, 0xff];
    pub const N5: [u8; 3] = [0xf6, 0xf7, 0xf9];
    pub const N10: [u8; 3] = [0xf1, 0xf2, 0xf4];
    pub const N15: [u8; 3] = [0xeb, 0xec, 0xf0];
    pub const N20: [u8; 3] = [0xe5, 0xe7, 0xeb];
    pub const N60: [u8; 3] = [0x8b, 0x96, 0xa7];
    pub const N80: [u8; 3] = [0x5a, 0x69, 0x81];
    pub const N300: [u8; 3] = [0x08, 0x1b, 0x3a];

    // Dark neutrals
    pub const DN0: [u8; 3] = [0x12, 0x14, 0x16];
    pub const DN10: [u8; 3] = [0x16, 0x19, 0x1d];
    pub const DN15: [u8; 3] = [0x1d, 0x20, 0x25];
    pub const DN20: [u8; 3] = [0x22, 0x26, 0x2b];
    pub const DN25: [u8; 3] = [0x28, 0x2d, 0x33];
    pub const DN30: [u8; 3] = [0x2c, 0x32, 0x3a];
    pub const DN60: [u8; 3] = [0x59, 0x64, 0x73];
    pub const DN90: [u8; 3] = [0x9f, 0xac, 0xbc];
    pub const DN200: [u8; 3] = [0xdf, 0xe2, 0xe7];

    // Semantic accents
    pub const R55: [u8; 3] = [0xd9, 0x1b, 0x1b]; // Red badge / danger
    pub const Y55: [u8; 3] = [0xfa, 0xc0, 0x00]; // Star / warning
    pub const GREEN_ONLINE: [u8; 3] = [0x22, 0xc5, 0x5e];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_msg_type_from_wire_str_and_json() {
        let cases = [
            ("webchat", msg_type::TEXT),
            ("chat.photo", msg_type::PHOTO),
            ("chat.voice", msg_type::VOICE),
            ("chat.sticker", msg_type::STICKER),
            ("chat.doodle", msg_type::DOODLE),
            ("chat.recommended", msg_type::CONTACT),
            ("chat.gif", msg_type::GIF),
            ("chat.location.new", msg_type::LOCATION),
            ("chat.video.msg", msg_type::VIDEO),
            ("share.file", msg_type::FILE),
            ("chat.undo", msg_type::UNDO),
            ("chat.list.action", msg_type::OA),
            ("chat.ecard", msg_type::ECARD),
            ("group.poll", msg_type::POLL),
            ("chat.webcontent", msg_type::ZINSTANT),
            ("chat.webcontent.v2", msg_type::ZINSTANT_V2),
            ("chat.todo", msg_type::TODO),
            ("chat.delete", msg_type::DELETE),
            ("chat.delete.everyone", msg_type::DELETE),
            ("chat.e2ee.replace", msg_type::E2EE_REPLACE_WAITING),
            ("18", msg_type::VIDEO),
        ];
        for (wire, expected) in cases {
            assert_eq!(msg_type::from_wire_str(wire), expected, "wire={wire}");
            assert_eq!(
                msg_type::from_json_value(&serde_json::Value::String(wire.to_string())),
                expected
            );
        }
        assert_eq!(msg_type::from_json_value(&serde_json::json!(19)), msg_type::FILE);
    }

    #[test]
    fn test_cli_msg_type_from_msg_type() {
        assert_eq!(cli_msg_type::from_msg_type(msg_type::TEXT), 1);
        assert_eq!(cli_msg_type::from_msg_type(msg_type::VOICE), 31);
        assert_eq!(cli_msg_type::from_msg_type(msg_type::PHOTO), 32);
        assert_eq!(cli_msg_type::from_msg_type(msg_type::PHOTO_2), 32);
        assert_eq!(cli_msg_type::from_msg_type(msg_type::STICKER), 36);
        assert_eq!(cli_msg_type::from_msg_type(msg_type::DOODLE), 37);
        assert_eq!(cli_msg_type::from_msg_type(msg_type::CONTACT), 38);
        assert_eq!(cli_msg_type::from_msg_type(msg_type::LINK_CLIENT), 40);
        assert_eq!(cli_msg_type::from_msg_type(msg_type::LOCATION), 43);
        assert_eq!(cli_msg_type::from_msg_type(msg_type::VIDEO), 44);
        assert_eq!(cli_msg_type::from_msg_type(msg_type::UNDO), 45);
        assert_eq!(cli_msg_type::from_msg_type(msg_type::FILE), 46);
        assert_eq!(cli_msg_type::from_msg_type(msg_type::GIF), 49);
        assert_eq!(cli_msg_type::from_msg_type(msg_type::ZINSTANT), 52);
        assert_eq!(cli_msg_type::from_msg_type(msg_type::ZINSTANT_V2), 61);
    }

    #[test]
    fn test_e2ee_and_pc_constants() {
        assert_eq!(signal_cmd::PULL_MSG_1_1, 510);
        assert_eq!(signal_cmd::PULL_MSG_GROUP, 511);
        assert_eq!(signal_cmd::E2EE_SUBMIT_BUNDLE, 540);
        assert_eq!(signal_cmd::E2EE_ENABLE, 581);
        assert_eq!(signal_cmd::E2EE_DOWNGRADE_GROUP, 582);
        assert_eq!(client_type::OS_CODE_LINUX, 8);
        assert_eq!(client_type::OS_CODE_MACOS, 6);
        assert_eq!(client_type::OS_CODE_WINDOWS, 7);
        assert_eq!(client_type::PC_USER_AGENT, "ZaloPC-linux-25v697");
        assert_eq!(client_type::ERR_KICKOUT, 600);
    }
}
