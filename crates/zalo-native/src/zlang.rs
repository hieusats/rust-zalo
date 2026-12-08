//! Linux-native Rust replacement for Zalo's `zlang` addon + embedded authentic Zalo PC 26.11.12
//! `lang-vi` (6,475 strings) & `lang-en` (6,475 strings) i18n catalog.

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;
use zalo_protocol::models::Language;

const EMBEDDED_LANG_VI_GZ: &[u8] = include_bytes!("../assets/lang-vi.json.gz");
const EMBEDDED_LANG_EN_GZ: &[u8] = include_bytes!("../assets/lang-en.json.gz");

static EMBEDDED_VI: OnceLock<HashMap<String, String>> = OnceLock::new();
static EMBEDDED_EN: OnceLock<HashMap<String, String>> = OnceLock::new();

fn decode_embedded_lang(gz_bytes: &[u8]) -> HashMap<String, String> {
    let mut dec = GzDecoder::new(gz_bytes);
    let mut json = String::new();
    dec.read_to_string(&mut json)
        .expect("embedded Zalo lang asset must be valid gzipped UTF-8");
    serde_json::from_str(&json).expect("embedded Zalo lang asset must be valid JSON object")
}

/// Embedded authentic Zalo PC 26.11.12 Vietnamese dictionary (6,475 strings).
pub fn embedded_vi_catalog() -> &'static HashMap<String, String> {
    EMBEDDED_VI.get_or_init(|| decode_embedded_lang(EMBEDDED_LANG_VI_GZ))
}

/// Embedded authentic Zalo PC 26.11.12 English dictionary (6,475 strings).
pub fn embedded_en_catalog() -> &'static HashMap<String, String> {
    EMBEDDED_EN.get_or_init(|| decode_embedded_lang(EMBEDDED_LANG_EN_GZ))
}

/// Single language detection hypothesis matching Zalo's `zlang.detect()` contract.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LanguageDetection {
    pub language: &'static str,
    pub confidence: f64,
}

/// Diagnostic metadata matching Zalo's `zlang.info()` contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZlangInfo {
    pub backend: &'static str,
    pub score_kind: &'static str,
    pub version: &'static str,
    pub platform: String,
    pub supported_languages: Vec<&'static str>,
    pub load_error: Option<String>,
}

/// Diagnostic metadata for the Linux native `zlang` engine.
pub fn zlang_info() -> ZlangInfo {
    ZlangInfo {
        backend: "zalo-native-rust-unicode-ngram",
        score_kind: "probability",
        version: "26.11.12-linux",
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        supported_languages: vec!["vi", "en", "zh", "ja", "ko", "th", "ru", "fr", "de", "es"],
        load_error: None,
    }
}

fn is_vietnamese_exclusive_lower(ch: char) -> bool {
    matches!(
        ch,
        'ă' | 'đ' | 'ơ' | 'ư'
            | 'ắ' | 'ằ' | 'ẳ' | 'ẵ' | 'ặ'
            | 'ấ' | 'ầ' | 'ẩ' | 'ẫ' | 'ậ'
            | 'ế' | 'ề' | 'ể' | 'ễ' | 'ệ'
            | 'ố' | 'ồ' | 'ổ' | 'ỗ' | 'ộ'
            | 'ớ' | 'ờ' | 'ở' | 'ỡ' | 'ợ'
            | 'ứ' | 'ừ' | 'ử' | 'ữ' | 'ự'
            | 'ả' | 'ã' | 'ạ'
            | 'ẻ' | 'ẽ' | 'ẹ'
            | 'ỉ' | 'ĩ' | 'ị'
            | 'ỏ' | 'õ' | 'ọ'
            | 'ủ' | 'ũ' | 'ụ'
            | 'ỳ' | 'ỷ' | 'ỹ' | 'ỵ'
    )
}

fn is_vietnamese_shared_lower(ch: char) -> bool {
    matches!(
        ch,
        'â' | 'ê' | 'ô' | 'á' | 'à' | 'é' | 'è' | 'í' | 'ì' | 'ó' | 'ò' | 'ú' | 'ù' | 'ý'
    )
}

/// Detect ranked candidate languages with confidence scores (0.0..=1.0).
/// Supports `vi`, `en`, `zh`, `ja`, `ko`, `th`, `ru`, `fr`, `de`, `es`.
/// Returns an empty vector when the input has no alphabetic/script signal.
pub fn detect_languages(text: &str, max_results: usize) -> Vec<LanguageDetection> {
    if max_results == 0 || text.trim().is_empty() {
        return Vec::new();
    }

    let lower = text.to_lowercase();

    let mut vi_exclusive = 0usize;
    let mut vi_shared = 0usize;
    let mut cjk = 0usize;
    let mut kana = 0usize;
    let mut hangul = 0usize;
    let mut thai = 0usize;
    let mut cyrillic = 0usize;
    let mut de_marks = 0usize;
    let mut fr_exclusive = 0usize;
    let mut es_exclusive = 0usize;
    let mut latin_alpha = 0usize;

    for ch in lower.chars() {
        if is_vietnamese_exclusive_lower(ch) {
            vi_exclusive += 1;
            latin_alpha += 1;
        } else if is_vietnamese_shared_lower(ch) {
            vi_shared += 1;
            latin_alpha += 1;
        } else if matches!(ch, 'ä' | 'ö' | 'ü' | 'ß') {
            de_marks += 1;
            latin_alpha += 1;
        } else if matches!(ch, 'ç' | 'œ' | 'æ' | 'ë' | 'ï' | 'î' | 'û') {
            fr_exclusive += 1;
            latin_alpha += 1;
        } else if matches!(ch, 'ñ' | '¿' | '¡') {
            es_exclusive += 1;
            if ch == 'ñ' {
                latin_alpha += 1;
            }
        } else if matches!(ch, '\u{3040}'..='\u{30FF}' | '\u{31F0}'..='\u{31FF}') {
            kana += 1;
        } else if matches!(ch, '\u{AC00}'..='\u{D7AF}' | '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}') {
            hangul += 1;
        } else if matches!(ch, '\u{0E00}'..='\u{0E7F}') {
            thai += 1;
        } else if matches!(ch, '\u{0400}'..='\u{04FF}') {
            cyrillic += 1;
        } else if matches!(ch, '\u{4E00}'..='\u{9FFF}' | '\u{3400}'..='\u{4DBF}') {
            cjk += 1;
        } else if ch.is_alphabetic() {
            latin_alpha += 1;
        }
    }

    let words: Vec<&str> = lower
        .split(|c: char| !c.is_alphabetic() && c != '\'')
        .filter(|w| !w.is_empty())
        .collect();

    const VI_WORDS: &[&str] = &[
        "xin", "chào", "tiếng", "việt", "của", "không", "những", "người", "trong", "được",
        "một", "các", "cho", "với", "này", "bánh", "mì", "phở", "cà", "phê", "cảm", "ơn",
        "nhắn", "tin", "bạn", "nhóm", "cuộc", "gọi", "có", "dấu", "tôi", "anh", "em", "là",
    ];
    const EN_WORDS: &[&str] = &[
        "the", "and", "for", "with", "this", "that", "from", "have", "hello", "native",
        "rust", "linux", "are", "you", "not", "but", "what", "all", "can", "your", "is",
        "in", "to", "of", "message", "messages", "chat", "settings", "file", "good", "morning",
    ];
    const FR_WORDS: &[&str] = &[
        "bonjour", "merci", "les", "des", "une", "est", "pour", "dans", "avec", "vous",
        "nous", "que", "qui", "pas", "très", "c'est", "comment", "allez", "salut", "mais",
        "sont", "être", "avoir", "tout", "bien",
    ];
    const DE_WORDS: &[&str] = &[
        "der", "die", "das", "und", "ist", "nicht", "ich", "mit", "für", "auf", "ein",
        "eine", "wir", "sie", "hallo", "danke", "guten", "tag", "wie", "geht", "ihnen",
        "über", "auch", "sind", "haben",
    ];
    const ES_WORDS: &[&str] = &[
        "hola", "gracias", "los", "las", "que", "por", "para", "con", "una", "como",
        "cómo", "pero", "está", "estás", "buenos", "días", "muy", "todo", "donde", "dónde",
        "usted", "nosotros", "quiero", "tengo",
    ];

    let count_matches = |dict: &[&str]| -> usize {
        words.iter().filter(|w| dict.contains(w)).count()
    };

    let vi_hits = count_matches(VI_WORDS);
    let en_hits = count_matches(EN_WORDS);
    let fr_hits = count_matches(FR_WORDS);
    let de_hits = count_matches(DE_WORDS);
    let es_hits = count_matches(ES_WORDS);

    let mut scores: [(&'static str, f64); 10] = [
        ("vi", 0.0),
        ("en", 0.0),
        ("zh", 0.0),
        ("ja", 0.0),
        ("ko", 0.0),
        ("th", 0.0),
        ("ru", 0.0),
        ("fr", 0.0),
        ("de", 0.0),
        ("es", 0.0),
    ];

    if kana > 0 {
        scores[3].1 += (kana as f64) * 4.5 + (cjk as f64) * 1.5;
        if cjk > 0 {
            scores[2].1 += (cjk as f64) * 0.4;
        }
    } else if cjk > 0 {
        scores[2].1 += (cjk as f64) * 3.5;
    }
    if hangul > 0 {
        scores[4].1 += (hangul as f64) * 4.5;
    }
    if thai > 0 {
        scores[5].1 += (thai as f64) * 4.5;
    }
    if cyrillic > 0 {
        scores[6].1 += (cyrillic as f64) * 4.5;
    }

    if latin_alpha > 0 || es_exclusive > 0 {
        if vi_exclusive > 0 {
            scores[0].1 += (vi_exclusive as f64) * 6.0 + (vi_shared as f64) * 2.5 + (vi_hits as f64) * 3.0;
        } else if vi_shared > 0 {
            let non_vi_cues = fr_exclusive + es_exclusive + de_marks + fr_hits + es_hits + de_hits;
            if non_vi_cues == 0 {
                scores[0].1 += (vi_shared as f64) * 3.8 + (vi_hits as f64) * 3.0;
            } else {
                scores[0].1 += (vi_shared as f64) * 1.2 + (vi_hits as f64) * 3.5;
            }
        } else if vi_hits > 0 {
            scores[0].1 += (vi_hits as f64) * 2.2;
        }

        if fr_exclusive > 0 || fr_hits > 0 {
            scores[7].1 += (fr_exclusive as f64) * 5.0
                + (fr_hits as f64) * 3.5
                + if fr_hits > 0 || fr_exclusive > 0 {
                    (vi_shared as f64) * 1.0
                } else {
                    0.0
                };
        }

        if de_marks > 0 || de_hits > 0 {
            scores[8].1 += (de_marks as f64) * 5.0 + (de_hits as f64) * 3.5;
        }

        if es_exclusive > 0 || es_hits > 0 {
            scores[9].1 += (es_exclusive as f64) * 5.5
                + (es_hits as f64) * 3.5
                + if es_hits > 0 || es_exclusive > 0 {
                    (vi_shared as f64) * 1.0
                } else {
                    0.0
                };
        }

        let other_latin_strong =
            vi_exclusive > 0 || de_marks > 0 || fr_exclusive > 0 || es_exclusive > 0 || fr_hits > 0 || de_hits > 0 || es_hits > 0;
        if en_hits > 0 {
            scores[1].1 += (en_hits as f64) * 3.5 + (latin_alpha as f64) * 0.2;
        } else if !other_latin_strong && vi_shared == 0 && vi_hits == 0 {
            scores[1].1 += (latin_alpha as f64) * 0.5;
        } else if latin_alpha > 0 {
            scores[1].1 += (latin_alpha as f64) * 0.05;
        }
    }

    let total: f64 = scores.iter().map(|(_, s)| *s).sum();
    if total <= 0.0 {
        return Vec::new();
    }

    let mut ranked: Vec<LanguageDetection> = scores
        .into_iter()
        .filter(|(_, s)| *s > 0.0)
        .map(|(language, s)| LanguageDetection {
            language,
            confidence: ((s / total) * 10_000.0).round() / 10_000.0,
        })
        .collect();

    ranked.sort_by(|a, b| {
        b.confidence
            .partial_cmp(&a.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.language.cmp(b.language))
    });
    ranked.truncate(max_results);
    ranked
}

/// Return the single highest-confidence BCP-47 language tag (or `None` if undetermined),
/// matching Zalo's `zlang.dominantLanguage()`.
pub fn dominant_language(text: &str) -> Option<&'static str> {
    detect_languages(text, 1).into_iter().next().map(|d| d.language)
}

/// Detect dominant language of a message (returns `"unknown"` if undetermined).
/// Preserves backward compatibility with existing callers while fixing uppercase Vietnamese detection.
pub fn detect_language(text: &str) -> &'static str {
    dominant_language(text).unwrap_or("unknown")
}

/// Complete i18n catalog embedding all 6,475 VI + 6,475 EN authentic Zalo PC 26.11.12 strings
/// plus curated bilingual UI keys for live Vietnamese/English switching with zero external path dependency.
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
        let mut vi = embedded_vi_catalog().clone();
        let mut en = embedded_en_catalog().clone();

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
            ("FILTER_FOCUSED", "Ưu tiên", "Focused"),
            ("FILTER_OTHER", "Khác", "Other"),
            ("FILTER_UNREAD", "Chưa đọc", "Unread"),
            ("FILTER_GROUPS", "Nhóm", "Groups"),
            ("FILTER_ARCHIVED", "Lưu trữ", "Archived"),
            ("FILTER_HIDDEN", "Trò chuyện ẩn", "Hidden Chats"),
            ("COMPOSER_HINT", "Nhập @, tin nhắn tới ", "Type @, message to "),
            ("SEND", "Gửi", "Send"),
            ("CANCEL", "Hủy", "Cancel"),
            ("CLOSE", "Đóng", "Close"),
            ("SAVE", "Lưu", "Save"),
            ("CONFIRM", "Xác nhận", "Confirm"),
            ("OK", "Đồng ý", "OK"),
            ("BACK", "Quay lại", "Back"),
            ("RETRY", "Thử lại", "Retry"),
            ("REFRESH", "Làm mới", "Refresh"),
            ("OPEN", "Mở", "Open"),
            ("DOWNLOAD", "Tải xuống", "Download"),
            ("UPLOAD", "Tải lên", "Upload"),
            ("ATTACH_FILE", "Đính kèm tệp", "Attach file"),
            ("ATTACH_IMAGE", "Gửi hình ảnh", "Send photo"),
            ("SCREENSHOT_BTN", "Chụp màn hình", "Capture screenshot"),
            ("SCREENSHOT_REGION_BTN", "Chụp vùng màn hình", "Capture region"),
            ("VOICE_RECORD_BTN", "Ghi âm tin nhắn thoại", "Record voice message"),
            ("VOICE_STOP_BTN", "Dừng ghi âm", "Stop recording"),
            ("EMOJI_BTN", "Biểu tượng cảm xúc", "Emoji"),
            ("STICKER_BTN", "Nhãn dán (Sticker)", "Stickers"),
            ("LOGIN_TITLE", "Đăng nhập Zalo", "Sign in to Zalo"),
            ("LOGIN_SUBTITLE", "Phiên bản Rust hiệu suất cao cho Linux", "High-performance Rust edition for Linux"),
            ("LOGIN_TAB_QR", "Với mã QR", "With QR Code"),
            ("LOGIN_TAB_PASS", "Số điện thoại", "Phone & Password"),
            ("LOGIN_TAB_ENT", "Zalo Enterprise", "Enterprise Email"),
            ("LOGIN_QR_HINT", "Mở ứng dụng Zalo trên điện thoại và quét mã QR để đăng nhập", "Open Zalo mobile app and scan this QR code to log in"),
            ("LOGIN_QR_REFRESH", "Tải lại mã QR", "Refresh QR Code"),
            ("LOGIN_PHONE_PLACEHOLDER", "Số điện thoại (+84...)", "Phone number (+84...)"),
            ("LOGIN_PASS_PLACEHOLDER", "Mật khẩu", "Password"),
            ("LOGIN_EMAIL_PLACEHOLDER", "Email doanh nghiệp", "Enterprise email"),
            ("LOGIN_SUBMIT_BTN", "Đăng nhập", "Sign in"),
            ("LOGIN_DEMO_BTN", "Khởi chạy Demo Workspace (Offline/Full UI)", "Launch Demo Workspace (Offline/Full UI)"),
            ("ONLINE", "Đang hoạt động", "Online"),
            ("OFFLINE", "Truy cập gần đây", "Recently active"),
            ("TYPING", "đang soạn tin...", "is typing..."),
            ("MEMBERS", "thành viên", "members"),
            ("E2EE_PROTECTED", "Mã hóa đầu cuối (Signal E2EE)", "End-to-End Encrypted (Signal E2EE)"),
            ("E2EE_VERIFY_TITLE", "Xác minh mã hóa đầu cuối (Signal E2EE)", "Verify End-to-End Encryption (Signal E2EE)"),
            ("E2EE_SAFETY_NUMBER", "Mã an toàn 60 chữ số", "60-Digit Safety Number"),
            ("E2EE_ENABLE_BTN", "Bật mã hóa đầu cuối", "Enable E2EE"),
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
            ("UNSTAR", "Bỏ đánh dấu", "Unstar"),
            ("PIN", "Ghim", "Pin"),
            ("UNPIN", "Bỏ ghim", "Unpin"),
            ("MUTE", "Tắt thông báo", "Mute"),
            ("UNMUTE", "Bật thông báo", "Unmute"),
            ("ARCHIVE", "Lưu trữ hội thoại", "Archive conversation"),
            ("HIDE_CHAT", "Ẩn trò chuyện", "Hide conversation"),
            ("MARK_UNREAD", "Đánh dấu chưa đọc", "Mark as unread"),
            ("MARK_READ", "Đánh dấu đã đọc", "Mark as read"),
            ("OCR", "Trích xuất chữ (OCR)", "Extract text (OCR)"),
            ("OCR_MISSING_VIE", "Thiếu gói tiếng Việt (tesseract-data-vie)", "Vietnamese OCR pack missing (tesseract-data-vie)"),
            ("COPY", "Sao chép", "Copy"),
            ("COPY_LINK", "Sao chép liên kết", "Copy link"),
            ("OPEN_EXTERNAL", "Mở bằng ứng dụng ngoài", "Open externally"),
            ("CREATE_GROUP", "Tạo nhóm mới", "Create New Group"),
            ("CREATE_GROUP_PLACEHOLDER", "Nhập tên nhóm...", "Enter group name..."),
            ("SELECT_MEMBERS", "Chọn thành viên", "Select members"),
            ("CREATE_POLL", "Tạo bình chọn", "Create Poll"),
            ("POLL_QUESTION_PLACEHOLDER", "Đặt câu hỏi bình chọn...", "Enter poll question..."),
            ("POLL_OPTION_PLACEHOLDER", "Nhập lựa chọn...", "Enter option..."),
            ("POLL_ADD_OPTION", "Thêm lựa chọn", "Add option"),
            ("POLL_MULTI_CHOICE", "Chọn nhiều phương án", "Allow multiple choices"),
            ("POLL_ANONYMOUS", "Bình chọn ẩn danh", "Anonymous poll"),
            ("POLL_VOTE", "Bình chọn", "Vote"),
            ("CREATE_TODO", "Giao việc To-Do", "Create To-Do"),
            ("TODO_TITLE_PLACEHOLDER", "Tiêu đề công việc...", "Task title..."),
            ("TODO_DESC_PLACEHOLDER", "Mô tả chi tiết...", "Detailed description..."),
            ("TODO_FILTER_ALL", "Tất cả việc", "All Tasks"),
            ("TODO_FILTER_OPEN", "Chưa xong", "Open"),
            ("TODO_FILTER_DONE", "Hoàn thành", "Completed"),
            ("DOODLE_BTN", "Vẽ Doodle", "Draw Doodle"),
            ("DOODLE_CLEAR", "Xóa nét vẽ", "Clear canvas"),
            ("DOODLE_SEND", "Gửi tranh Doodle", "Send Doodle"),
            ("QUICK_MSG_BTN", "Tin nhắn nhanh", "Quick Messages"),
            ("CONTACTS_FRIENDS", "Danh sách bạn bè", "Friends List"),
            ("CONTACTS_GROUPS", "Danh sách nhóm", "Groups List"),
            ("CONTACTS_REQUESTS", "Lời mời kết bạn", "Friend Requests"),
            ("CONTACTS_ADD_FRIEND", "Thêm bạn", "Add Friend"),
            ("CONTACTS_ACCEPT", "Đồng ý", "Accept"),
            ("CONTACTS_DECLINE", "Từ chối", "Decline"),
            ("CLOUD_TITLE", "Cloud của tôi", "My Cloud"),
            ("CLOUD_HINT", "Lưu trữ tin nhắn, ảnh và tệp cá nhân đồng bộ mọi thiết bị", "Store personal messages, photos, and files across devices"),
            ("CALL_AUDIO", "Gọi thoại", "Audio Call"),
            ("CALL_VIDEO", "Gọi video", "Video Call"),
            ("CALL_INCOMING_AUDIO", "Cuộc gọi thoại đến", "Incoming audio call"),
            ("CALL_INCOMING_VIDEO", "Cuộc gọi video đến", "Incoming video call"),
            ("CALL_OUTGOING", "Đang đổ chuông...", "Ringing..."),
            ("CALL_ACTIVE", "Đang trong cuộc gọi", "In call"),
            ("CALL_ON_HOLD", "Đang giữ máy", "On hold"),
            ("CALL_ENDED", "Cuộc gọi đã kết thúc", "Call ended"),
            ("CALL_ACCEPT", "Nghe máy", "Accept"),
            ("CALL_DECLINE", "Từ chối", "Decline"),
            ("CALL_END", "Kết thúc", "End Call"),
            ("CALL_MUTE_MIC", "Tắt micro", "Mute mic"),
            ("CALL_UNMUTE_MIC", "Bật micro", "Unmute mic"),
            ("CALL_TOGGLE_CAM", "Bật/Tắt camera", "Toggle camera"),
            ("CALL_SCREENSHARE", "Chia sẻ màn hình", "Share screen"),
            ("CALL_HOLD", "Giữ máy", "Hold"),
            ("SETTINGS_GENERAL", "Cài đặt chung", "General"),
            ("SETTINGS_SECURITY", "Tài khoản & Bảo mật", "Security"),
            ("SETTINGS_PRIVACY", "Quyền riêng tư", "Privacy"),
            ("SETTINGS_SYNC", "Đồng bộ tin nhắn", "Sync"),
            ("SETTINGS_THEME", "Giao diện", "Appearance"),
            ("SETTINGS_NOTI", "Thông báo", "Notifications"),
            ("SETTINGS_MESSAGES", "Tin nhắn", "Messages"),
            ("SETTINGS_CALL", "Cuộc gọi", "Calls"),
            ("SETTINGS_UTILITIES", "Tiện ích & Hiệu suất", "Utilities & Perf"),
            ("SETTINGS_LANGUAGE", "Ngôn ngữ", "Language"),
            ("SETTINGS_SERVER", "Máy chủ", "Server"),
            ("SETTINGS_AUTOSTART", "Khởi chạy cùng Linux (~/.config/autostart)", "Launch on Linux startup (~/.config/autostart)"),
            ("SETTINGS_CLOSE_TO_TRAY", "Thu gọn khay hệ thống khi đóng cửa sổ", "Minimize to system tray on close"),
            ("SETTINGS_INSTALL_DESKTOP", "Cài đặt lối tắt Linux (.desktop)", "Install Linux desktop launcher (.desktop)"),
            ("SETTINGS_E2EE_AUTO", "Tự động bật E2EE cho hội thoại 1:1 mới", "Auto-enable E2EE for new 1:1 chats"),
            ("SETTINGS_SEEN_RECEIPTS", "Hiển thị trạng thái 'Đã xem'", "Show 'Seen' receipts"),
            ("SETTINGS_TYPING_INDICATOR", "Hiển thị 'Đang soạn tin...'", "Show 'Typing...' indicator"),
            ("SETTINGS_VACUUM_DB", "Tối ưu hóa SQLite (VACUUM)", "Optimize SQLite (VACUUM)"),
            ("SETTINGS_THEME_LIGHT", "Sáng (Zalo Classic)", "Light (Zalo Classic)"),
            ("SETTINGS_THEME_DARK", "Tối (Zalo Dark)", "Dark (Zalo Dark)"),
            ("SETTINGS_FONT_SCALE", "Tỉ lệ giao diện", "UI Scale"),
            ("SETTINGS_NOTI_ENABLE", "Bật thông báo màn hình Linux", "Enable Linux desktop notifications"),
            ("SETTINGS_NOTI_PREVIEW", "Hiển thị nội dung xem trước", "Show message preview"),
            ("SETTINGS_NOTI_SOUND", "Âm thanh thông báo", "Notification sound"),
            ("SETTINGS_NOTI_TEST", "Gửi thông báo thử nghiệm", "Send test notification"),
            ("SETTINGS_ENTER_SEND", "Nhấn Enter để gửi tin nhắn", "Press Enter to send"),
            ("SETTINGS_MIC_DEVICE", "Micro đầu vào", "Input microphone"),
            ("SETTINGS_SPEAKER_DEVICE", "Loa / Tai nghe", "Output speaker"),
            ("SETTINGS_CAMERA_DEVICE", "Camera video", "Video camera"),
            ("SETTINGS_RUN_BENCHMARK", "Chạy Benchmark Hiệu suất", "Run Performance Benchmark"),
            ("SETTINGS_NATIVE_MODULES", "16 Mô-đun Native Linux", "16 Linux Native Modules"),
            ("LOGOUT", "Đăng xuất", "Log out"),
        ];

        for (k, v, e) in entries {
            vi.insert((*k).to_string(), (*v).to_string());
            en.insert((*k).to_string(), (*e).to_string());
        }

        Self { vi, en }
    }

    /// Optionally override/enrich dictionary directly from Zalo's recovered `lang-vi.*.js` and `lang-en.*.js` bundles.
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

    /// Alias for `load_recovered_bundle_dir` to support optional external overrides cleanly.
    pub fn load_from_recovered_dir(&mut self, lazy_dir: &Path) -> usize {
        self.load_recovered_bundle_dir(lazy_dir)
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
