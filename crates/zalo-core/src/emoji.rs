//! Zalo emoji shortcodes, reaction palette, and built-in sticker packs.

use zalo_protocol::models::{StickerCategory, StickerItem};

pub const QUICK_REACTIONS: &[&str] = &["❤️", "👍", "😆", "😮", "😢", "😡"];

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

/// Replace Zalo ASCII/slash shortcodes in message text with crisp Unicode emojis.
pub fn expand_zalo_shortcodes(input: &str) -> String {
    let mut tokens: Vec<String> = Vec::new();
    for part in input.split(' ') {
        if let Some((_, emo)) = EMOJI_SHORTCODES.iter().find(|(code, _)| *code == part) {
            tokens.push((*emo).to_string());
        } else {
            tokens.push(part.to_string());
        }
    }
    tokens.join(" ")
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
