//! Authentic Zalo PC 26.11.12 emoji shortcodes, VI/EN keyword suggestions,
//! categorized emoji picker (with recents), reaction palette, and built-in sticker packs.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use zalo_native::zemoji_data;
use zalo_protocol::models::{StickerCategory, StickerItem};

pub const QUICK_REACTIONS: &[&str] = &["❤️", "👍", "😆", "😮", "😢", "😡"];

pub fn quick_reactions() -> &'static [&'static str] {
    QUICK_REACTIONS
}

pub const EMOJI_SHORTCODES: &[(&str, &str)] = &[
    (":)", "😊"),
    (":-)", "😊"),
    (":d", "😄"),
    (":D", "😄"),
    (":')", "😂"),
    (":-*", "😘"),
    (":*", "😘"),
    ("/-heart", "❤️"),
    ("/-strong", "👍"),
    ("/-weak", "👎"),
    ("/-ok", "👌"),
    ("/-rose", "🌹"),
    ("/-coffee", "☕"),
    ("/-beer", "🍺"),
    ("/-cake", "🎂"),
    (":3", "😺"),
    (":(", "😞"),
    (":((", "😭"),
    (":p", "😛"),
    (";d", "😜"),
    ("8-)", "😎"),
    ("b-)", "😎"),
    (":o", "😮"),
    (":$", "😳"),
    (":-h", "👋"),
    ("/-thanks", "🙏"),
    ("/-clap", "👏"),
    ("/-fire", "🔥"),
    ("/-star", "⭐"),
    ("/-rocket", "🚀"),
];

pub const EMOJI_PICKER_GRID: &[&str] = &[
    "😀", "😃", "😄", "😁", "😆", "😂", "🤣", "😊",
    "😇", "😍", "🥰", "😘", "😋", "😜", "🤪", "😎",
    "🤩", "🥳", "😏", "😒", "😞", "😔", "😢", "😭",
    "😤", "😠", "😡", "🤯", "😳", "🥵", "🥶", "😱",
    "🤔", "🤫", "🤭", "😴", "🤒", "🤕", "🤠", "🥳",
    "👍", "👎", "👌", "✌️", "🤞", "👏", "🙌", "🙏",
    "❤️", "🧡", "💛", "💚", "💙", "💜", "🔥", "⭐",
    "🎉", "🎊", "🎂", "☕", "🍺", "🚀", "💻", "🐧",
];

/// A titled category of emojis rendered in the full Zalo PC emoji picker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmojiCategory {
    pub id: String,
    pub name: String,
    pub icon: String,
    pub emojis: Vec<String>,
}

/// Replace all 1,636 authentic Zalo PC shortcodes (`:name:`, `/-*`, and ASCII emoticons)
/// with Unicode emojis, preserving punctuation, newlines, URLs, and timestamps.
pub fn expand_zalo_shortcodes(input: &str) -> String {
    zemoji_data::expand_authentic_shortcodes(input)
}

/// Suggest emojis for a Vietnamese or English keyword using authentic Zalo PC `sg_emo.json`
/// (3,813 VI/EN keyword entries).
pub fn suggest_emojis(keyword: &str) -> Vec<String> {
    zemoji_data::suggest_emojis_for_keyword(keyword, 16)
}

/// Suggest up to `max_results` emojis for a Vietnamese or English keyword.
pub fn suggest_emojis_limit(keyword: &str, max_results: usize) -> Vec<String> {
    zemoji_data::suggest_emojis_for_keyword(keyword, max_results)
}

/// Return the full categorized Zalo PC emoji picker catalog (well over 150+ unique emojis,
/// NOT truncated to 32) without a recents section.
pub fn all_picker_emojis() -> Vec<EmojiCategory> {
    all_picker_emojis_with_recents(&[])
}

/// Return the full categorized Zalo PC emoji picker catalog, prepending a `"Gần đây"` category
/// whenever `recents` is non-empty.
pub fn all_picker_emojis_with_recents(recents: &[String]) -> Vec<EmojiCategory> {
    let mut categories = Vec::with_capacity(8);

    if !recents.is_empty() {
        let mut seen = HashSet::new();
        let deduped: Vec<String> = recents
            .iter()
            .filter(|e| !e.trim().is_empty() && seen.insert(e.as_str()))
            .take(32)
            .cloned()
            .collect();
        if !deduped.is_empty() {
            categories.push(EmojiCategory {
                id: "recent".into(),
                name: "Gần đây".into(),
                icon: "🕒".into(),
                emojis: deduped,
            });
        }
    }

    let mut zalo_seen = HashSet::new();
    let mut zalo_classic: Vec<String> = Vec::new();
    for (_, disp) in zemoji_data::list_slash_shortcodes() {
        if !disp.starts_with("/-") && zalo_seen.insert(disp) {
            zalo_classic.push(disp.to_string());
        }
    }
    if !zalo_classic.is_empty() {
        categories.push(EmojiCategory {
            id: "zalo_classic".into(),
            name: "Zalo Kinh điển".into(),
            icon: "💙".into(),
            emojis: zalo_classic,
        });
    }

    let static_sections: &[(&str, &str, &str, &[&str])] = &[
        (
            "smileys",
            "Biểu cảm & Mặt cười",
            "😊",
            &[
                "😀", "😃", "😄", "😁", "😆", "😅", "🤣", "😂", "🙂", "🙃", "😉", "😊",
                "😇", "🥰", "😍", "🤩", "😘", "😗", "😚", "😙", "🥲", "😋", "😛", "😜",
                "🤪", "😝", "🤑", "🤗", "🤭", "🤫", "🤔", "🤐", "🤨", "😐", "😑", "😶",
                "😏", "😒", "🙄", "😬", "🤥", "😌", "😔", "😪", "🤤", "😴", "😷", "🤒",
                "🤕", "🤢", "🤮", "🤧", "🥵", "🥶", "🥴", "😵", "🤯", "🤠", "🥳", "🥸",
                "😎", "🤓", "🧐", "😕", "😟", "🙁", "😮", "😯", "😲", "😳", "🥺", "😦",
                "😧", "😨", "😰", "😥", "😢", "😭", "😱", "😖", "😣", "😞", "😓", "😩",
                "😫", "🥱", "😤", "😡", "😠", "🤬", "😈", "👿", "💀", "💩", "🤡", "👻",
            ],
        ),
        (
            "gestures_hearts",
            "Cử chỉ & Trái tim",
            "❤️",
            &[
                "👋", "🤚", "🖐️", "✋", "🖖", "👌", "🤌", "🤏", "✌️", "🤞", "🤟", "🤘",
                "🤙", "👈", "👉", "👆", "👇", "☝️", "👍", "👎", "✊", "👊", "🤛", "🤜",
                "👏", "🙌", "👐", "🤲", "🤝", "🙏", "💪", "🫶",
                "❤️", "🧡", "💛", "💚", "💙", "💜", "🖤", "🤍", "🤎", "💔", "❤️‍🔥", "💕",
                "💞", "💓", "💗", "💖", "💘", "💝", "💯", "💢", "💥", "💫", "💦", "💤",
            ],
        ),
        (
            "food_drink",
            "Ẩm thực & Đồ uống",
            "☕",
            &[
                "☕", "🍵", "🧋", "🍺", "🍻", "🥂", "🍷", "🥃", "🍸", "🍹", "🧃", "🥛",
                "🍜", "🍲", "🍛", "🍣", "🍱", "🥟", "🍤", "🍙", "🍚", "🍘", "🍥", "🍢",
                "🍔", "🍟", "🍕", "🌭", "🥪", "🌮", "🌯", "🥗", "🥩", "🍗", "🍖", "🍳",
                "🥐", "🥖", "🥨", "🥞", "🧇", "🧀", "🍰", "🎂", "🧁", "🥧", "🍫", "🍬",
                "🍭", "🍮", "🍯", "🍩", "🍪", "🍓", "🍒", "🍑", "🥭", "🍍", "🍉", "🍊",
            ],
        ),
        (
            "nature_animals",
            "Thiên nhiên & Thú cưng",
            "🐧",
            &[
                "🐶", "🐱", "🐭", "🐹", "🐰", "🦊", "🐻", "🐼", "🐨", "🐯", "🦁", "🐮",
                "🐷", "🐸", "🐵", "🙈", "🙉", "🙊", "🐔", "🐧", "🐦", "🐤", "🦆", "🦅",
                "🦉", "🦇", "🐺", "🐴", "🦄", "🐝", "🦋", "🐌", "🐞", "🐢", "🐍", "🐙",
                "🦀", "🦞", "🐬", "🐳", "🦈", "🌸", "💮", "🏵️", "🌹", "🥀", "🌺", "🌻",
                "🌼", "🌷", "🌱", "🌲", "🌳", "🌴", "🌵", "🍀", "🍁", "🍂", "🌈", "☀️",
                "🌤️", "⛅", "🌧️", "⛈️", "❄️", "🔥", "⭐", "🌟", "✨", "⚡", "🌙", "🌍",
            ],
        ),
        (
            "activities_objects",
            "Hoạt động & Công việc",
            "🚀",
            &[
                "🎉", "🎊", "🎈", "🎁", "🎀", "🏆", "🥇", "🥈", "🥉", "⚽", "🏀", "🏈",
                "⚾", "🎾", "🏐", "🏓", "🏸", "🎮", "🕹️", "🎲", "🎯", "🎸", "🎹", "🎧",
                "🎤", "🎬", "📸", "💻", "🖥️", "⌨️", "🖱️", "📱", "☎️", "🔋", "🔌", "💡",
                "🔦", "🕯️", "📚", "📖", "📝", "✏️", "📌", "📍", "📎", "📅", "📆", "📊",
                "📈", "📉", "🔒", "🔓", "🔑", "🛡️", "⚙️", "🔧", "🔨", "🚀", "✈️", "🚗",
                "🛵", "🚲", "⛵", "🏠", "🏢", "🏥", "🏦", "✅", "❌", "⚠️", "❗", "❓",
            ],
        ),
    ];

    for &(id, name, icon, list) in static_sections {
        categories.push(EmojiCategory {
            id: id.into(),
            name: name.into(),
            icon: icon.into(),
            emojis: list.iter().map(|s| (*s).to_string()).collect(),
        });
    }

    categories
}

pub fn default_sticker_categories() -> Vec<StickerCategory> {
    vec![
        StickerCategory {
            id: 101,
            name: "Ami Bụng Bự".into(),
            stickers: vec![
                StickerItem { id: "ami_1".into(), cate_id: 101, sticker_type: 1, label: "Chào bạn!".into(), emoji_fallback: "👋😊".into(), url: None },
                StickerItem { id: "ami_2".into(), cate_id: 101, sticker_type: 1, label: "OK luôn!".into(), emoji_fallback: "👌✨".into(), url: None },
                StickerItem { id: "ami_3".into(), cate_id: 101, sticker_type: 1, label: "Cảm ơn nhiều!".into(), emoji_fallback: "🙏❤️".into(), url: None },
                StickerItem { id: "ami_4".into(), cate_id: 101, sticker_type: 1, label: "Hết sảy!".into(), emoji_fallback: "🔥🎉".into(), url: None },
                StickerItem { id: "ami_5".into(), cate_id: 101, sticker_type: 1, label: "Đang tới đây".into(), emoji_fallback: "🏃💨".into(), url: None },
                StickerItem { id: "ami_6".into(), cate_id: 101, sticker_type: 1, label: "Cà phê thôi".into(), emoji_fallback: "☕😎".into(), url: None },
            ],
        },
        StickerCategory {
            id: 102,
            name: "Mèo Rust Linux".into(),
            stickers: vec![
                StickerItem { id: "rust_1".into(), cate_id: 102, sticker_type: 1, label: "Blazing Fast!".into(), emoji_fallback: "🦀⚡".into(), url: None },
                StickerItem { id: "rust_2".into(), cate_id: 102, sticker_type: 1, label: "Linux Native".into(), emoji_fallback: "🐧💙".into(), url: None },
                StickerItem { id: "rust_3".into(), cate_id: 102, sticker_type: 1, label: "Zero Leaks".into(), emoji_fallback: "🛡️✅".into(), url: None },
                StickerItem { id: "rust_4".into(), cate_id: 102, sticker_type: 1, label: "Ship It!".into(), emoji_fallback: "🚀🎯".into(), url: None },
            ],
        },
    ]
}
