//! Linux-native Rust replacement for Zalo's `zlang` addon + recovered `lang-vi` / `lang-en` i18n loader.

use std::collections::HashMap;
use std::path::Path;
use zalo_protocol::models::Language;

/// Detect dominant language of a message (Vietnamese vs English vs CJK).
pub fn detect_language(text: &str) -> &'static str {
    let mut vi_marks = 0usize;
    let mut cjk = 0usize;
    let mut ascii_alpha = 0usize;

    for ch in text.chars() {
        match ch {
            'ă' | 'â' | 'đ' | 'ê' | 'ô' | 'ơ' | 'ư' | 'Ă' | 'Â' | 'Đ' | 'Ê' | 'Ô' | 'Ơ' | 'Ư'
            | 'á' | 'à' | 'ả' | 'ã' | 'ạ' | 'ắ' | 'ằ' | 'ẳ' | 'ẵ' | 'ặ' | 'ấ' | 'ầ' | 'ẩ'
            | 'ẫ' | 'ậ' | 'é' | 'è' | 'ẻ' | 'ẽ' | 'ẹ' | 'ế' | 'ề' | 'ể' | 'ễ' | 'ệ' | 'í'
            | 'ì' | 'ỉ' | 'ĩ' | 'ị' | 'ó' | 'ò' | 'ỏ' | 'õ' | 'ọ' | 'ố' | 'ồ' | 'ổ' | 'ỗ'
            | 'ộ' | 'ớ' | 'ờ' | 'ở' | 'ỡ' | 'ợ' | 'ú' | 'ù' | 'ủ' | 'ũ' | 'ụ' | 'ứ' | 'ừ'
            | 'ử' | 'ữ' | 'ự' | 'ý' | 'ỳ' | 'ỷ' | 'ỹ' | 'ỵ' => vi_marks += 1,
            '\u{4E00}'..='\u{9FFF}' => cjk += 1,
            c if c.is_ascii_alphabetic() => ascii_alpha += 1,
            _ => {}
        }
    }

    if vi_marks >= 1 {
        "vi"
    } else if cjk >= 2 {
        "zh"
    } else if ascii_alpha > 0 {
        "en"
    } else {
        "unknown"
    }
}

/// Complete i18n catalog supporting live Vietnamese/English switching,
/// plus optional dynamic loading from recovered `pc-dist/lazy/lang-vi.*.js` & `lang-en.*.js`.
pub struct I18nCatalog {
    vi: HashMap<String, String>,
    en: HashMap<String, String>,
}

impl Default for I18nCatalog {
    fn default() -> Self {
        Self::new()
    }
}

impl I18nCatalog {
    pub fn new() -> Self {
        let mut vi = HashMap::new();
        let mut en = HashMap::new();

        let entries: &[(&str, &str, &str)] = &[
            ("APP_TITLE", "Zalo Rust — Linux Native", "Zalo Rust — Linux Native"),
            ("NAV_CHATS", "Tin nhắn", "Messages"),
            ("NAV_CONTACTS", "Danh bạ", "Contacts"),
            ("NAV_TODO", "To-Do", "To-Do"),
            ("NAV_CLOUD", "Cloud của tôi", "My Cloud"),
            ("NAV_TOOLS", "Tiện ích & Hiệu suất", "Tools & Perf"),
            ("NAV_SETTINGS", "Cài đặt", "Settings"),
            ("SEARCH_PLACEHOLDER", "Tìm kiếm tin nhắn, bạn bè, nhóm... (Ctrl+K)", "Search messages, friends, groups... (Ctrl+K)"),
            ("FILTER_ALL", "Tất cả", "All"),
            ("FILTER_UNREAD", "Chưa đọc", "Unread"),
            ("FILTER_GROUPS", "Nhóm", "Groups"),
            ("COMPOSER_HINT", "Nhập @, tin nhắn tới ", "Type @, message to "),
            ("SEND", "Gửi", "Send"),
            ("LOGIN_TITLE", "Đăng nhập Zalo", "Sign in to Zalo"),
            ("LOGIN_SUBTITLE", "Phiên bản Rust hiệu suất cao cho Linux", "High-performance Rust edition for Linux"),
            ("LOGIN_TAB_QR", "Với mã QR", "With QR Code"),
            ("LOGIN_TAB_PASS", "Số điện thoại", "Phone & Password"),
            ("LOGIN_TAB_ENT", "Zalo Enterprise", "Enterprise Email"),
            ("LOGIN_QR_HINT", "Mở ứng dụng Zalo trên điện thoại và quét mã QR để đăng nhập", "Open Zalo mobile app and scan this QR code to log in"),
            ("LOGIN_QR_REFRESH", "Tải lại mã QR", "Refresh QR Code"),
            ("LOGIN_DEMO_BTN", "Khởi chạy Demo Workspace (Offline/Full UI)", "Launch Demo Workspace (Offline/Full UI)"),
            ("ONLINE", "Đang hoạt động", "Online"),
            ("OFFLINE", "Truy cập gần đây", "Recently active"),
            ("MEMBERS", "thành viên", "members"),
            ("E2EE_PROTECTED", "Mã hóa đầu cuối (Signal E2EE)", "End-to-End Encrypted (Signal E2EE)"),
            ("INFO_PANEL_TITLE", "Thông tin hội thoại", "Conversation Info"),
            ("MEDIA_SECTION", "Ảnh / Video", "Photos / Videos"),
            ("FILES_SECTION", "Tệp đính kèm", "Files"),
            ("LINKS_SECTION", "Liên kết", "Links"),
            ("BOARD_SECTION", "Bảng tin nhóm", "Group Board"),
            ("PINNED_MSG", "Tin nhắn đã ghim", "Pinned message"),
            ("RECALLED_MSG", "Tin nhắn đã được thu hồi", "Message was recalled"),
            ("REPLY", "Trả lời", "Reply"),
            ("FORWARD", "Chuyển tiếp", "Forward"),
            ("RECALL", "Thu hồi", "Recall"),
            ("DELETE", "Xóa", "Delete"),
            ("STAR", "Đánh dấu", "Star"),
            ("PIN", "Ghim", "Pin"),
            ("OCR", "Trích xuất chữ (OCR)", "Extract text (OCR)"),
            ("COPY", "Sao chép", "Copy"),
            ("CREATE_GROUP", "Tạo nhóm mới", "Create New Group"),
            ("CREATE_POLL", "Tạo bình chọn", "Create Poll"),
            ("CREATE_TODO", "Giao việc To-Do", "Create To-Do"),
            ("DOODLE_BTN", "Vẽ Doodle", "Draw Doodle"),
            ("QUICK_MSG_BTN", "Tin nhắn nhanh", "Quick Messages"),
            ("SETTINGS_GENERAL", "Cài đặt chung", "General"),
            ("SETTINGS_SECURITY", "Tài khoản & Bảo mật", "Security"),
            ("SETTINGS_PRIVACY", "Quyền riêng tư", "Privacy"),
            ("SETTINGS_SYNC", "Đồng bộ tin nhắn", "Sync"),
            ("SETTINGS_THEME", "Giao diện", "Appearance"),
            ("SETTINGS_NOTI", "Thông báo", "Notifications"),
            ("SETTINGS_MESSAGES", "Tin nhắn", "Messages"),
            ("SETTINGS_CALL", "Cuộc gọi", "Calls"),
            ("SETTINGS_UTILITIES", "Tiện ích & Hiệu suất", "Utilities & Perf"),
            ("LOGOUT", "Đăng xuất", "Log out"),
        ];

        for (k, v, e) in entries {
            vi.insert((*k).to_string(), (*v).to_string());
            en.insert((*k).to_string(), (*e).to_string());
        }

        Self { vi, en }
    }

    /// Optionally enrich dictionary directly from Zalo's recovered `lang-vi.*.js` and `lang-en.*.js` bundles.
    pub fn load_recovered_bundle_dir(&mut self, lazy_dir: &Path) -> usize {
        let mut loaded = 0;
        let Ok(entries) = std::fs::read_dir(lazy_dir) else {
            return 0;
        };
        for entry in entries.filter_map(|e| e.ok()) {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("lang-vi.") && name.ends_with(".js") {
                if let Ok(map) = parse_webpack_json_parse(&entry.path()) {
                    loaded += map.len();
                    for (k, v) in map {
                        self.vi.entry(k).or_insert(v);
                    }
                }
            } else if name.starts_with("lang-en.") && name.ends_with(".js") {
                if let Ok(map) = parse_webpack_json_parse(&entry.path()) {
                    loaded += map.len();
                    for (k, v) in map {
                        self.en.entry(k).or_insert(v);
                    }
                }
            }
        }
        loaded
    }

    pub fn t<'a>(&'a self, lang: Language, key: &'a str) -> &'a str {
        let map = match lang {
            Language::Vietnamese => &self.vi,
            Language::English => &self.en,
        };
        map.get(key)
            .or_else(|| self.vi.get(key))
            .map(|s| s.as_str())
            .unwrap_or(key)
    }

    pub fn entry_count(&self) -> (usize, usize) {
        (self.vi.len(), self.en.len())
    }
}

fn parse_webpack_json_parse(path: &Path) -> anyhow::Result<HashMap<String, String>> {
    let raw = std::fs::read_to_string(path)?;
    let marker = "JSON.parse('";
    let start = raw
        .find(marker)
        .ok_or_else(|| anyhow::anyhow!("JSON.parse marker not found"))?
        + marker.len();
    let end = raw[start..]
        .rfind("')")
        .ok_or_else(|| anyhow::anyhow!("JSON.parse closing marker not found"))?
        + start;
    // Unescape JS single-quoted string literal (`\'` -> `'`, `\\` -> `\`)
    let slice = &raw[start..end];
    let mut unescaped = String::with_capacity(slice.len());
    let mut chars = slice.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\'') => unescaped.push('\''),
                Some('\\') => unescaped.push('\\'),
                Some(other) => {
                    unescaped.push('\\');
                    unescaped.push(other);
                }
                None => break,
            }
        } else {
            unescaped.push(c);
        }
    }
    let parsed: HashMap<String, String> = serde_json::from_str(&unescaped)?;
    Ok(parsed)
}
