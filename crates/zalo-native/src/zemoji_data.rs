//! Authentic Zalo PC 26.11.12 emoji shortcodes (`emoji-data.json`, 1,636 entries)
//! and VI/EN keyword-to-emoji suggestion catalog (`sg_emo.json`, 3,813 entries),
//! embedded cleanly as compact gzipped JSON with zero external runtime path dependency.

use flate2::read::GzDecoder;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::sync::OnceLock;

const EMOJI_DATA_GZ: &[u8] = include_bytes!("../assets/emoji-data.json.gz");
const SG_EMO_GZ: &[u8] = include_bytes!("../assets/sg_emo.json.gz");

pub struct EmojiDataset {
    /// Exact 1,636 authentic Zalo PC `emoji-data.json` shortcode entries.
    pub shortcodes: HashMap<String, String>,
    /// Exact 3,813 authentic Zalo PC `sg_emo.json` VI/EN keyword -> emoji suggestions.
    pub suggestions: HashMap<String, Vec<String>>,
    suggestions_lower: Vec<(String, String)>,
    sprite_unicode: HashMap<&'static str, &'static str>,
}

static DATASET: OnceLock<EmojiDataset> = OnceLock::new();

fn decompress_gz_str(bytes: &[u8]) -> String {
    let mut dec = GzDecoder::new(bytes);
    let mut out = String::new();
    dec.read_to_string(&mut out)
        .expect("embedded Zalo emoji asset gzip must be valid UTF-8");
    out
}

fn build_sprite_unicode_map() -> HashMap<&'static str, &'static str> {
    HashMap::from([
        ("/-heart", "❤️"),
        ("/-strong", "👍"),
        ("/-showlove", "🥰"),
        ("/-beer", "🍺"),
        ("/-coffee", "☕"),
        ("/-rose", "🌹"),
        ("/-fade", "🥀"),
        ("/-bd", "🎂"),
        ("/-bome", "💣"),
        ("/-cake", "🍰"),
        ("/-break", "💔"),
        ("/-shit", "💩"),
        ("/-li", "⚡"),
        ("/-weak", "👎"),
        ("/-ok", "👌"),
        ("/-v", "✌️"),
        ("/-thanks", "🙏"),
        ("/-punch", "👊"),
        ("/-share", "🤝"),
        ("/-no", "🙅"),
        ("/-bad", "🚫"),
        ("/-loveu", "🤟"),
        ("/-flag", "🚩"),
        ("/-jj", "🤙"),
        (":)", "🙂"),
        (":))", "😄"),
        (":d", "😀"),
        (":(", "🙁"),
        (":((", "😢"),
        (":-((", "😭"),
        (":')", "🥹"),
        (":-*", "😘"),
        (":*", "😘"),
        (":3", "😺"),
        ("--b", "👍"),
        (":b", "😋"),
        (";d", "😜"),
        (":~", "😕"),
        (":>", "😏"),
        (";p", "😜"),
        (":p", "😛"),
        (";o", "😮"),
        (":o", "😮"),
        (":$", "😳"),
        (":-h", "👋"),
        ("x-)", "😍"),
        ("8-)", "😎"),
        (";-d", "😆"),
        (":q", "😵"),
        ("b-)", "😎"),
        (";?", "🤔"),
        (":|", "😐"),
        (":-|", "😐"),
        (";xx", "😵"),
        (":--|", "😒"),
        (";g", "😬"),
        (":z", "😴"),
        (":l", "😖"),
        ("p-(", "😤"),
        (":-bye", "👋"),
        (":x", "🤐"),
        ("|-)", "😪"),
        (":wipe", "😅"),
        (":!", "😬"),
        ("8*", "🤩"),
        (":-dig", "🫣"),
        (":t", "😖"),
        ("&-(", "😫"),
        (";-)", "😉"),
        (":handclap", "👏"),
        (">-|", "😠"),
        (":-f", "🤪"),
        (":-l", "🥱"),
        (":-r", "🤤"),
        (";-/", "😕"),
        (";-x", "🤐"),
        (":-o", "😲"),
        (":-s", "😖"),
        ("8*)", "🤩"),
        (";!", "😳"),
        (";f", "😤"),
        (":;", "😏"),
        (":v", "😆"),
        (";-a", "😇"),
        (":-<", "😞"),
        ("$-)", "🤑"),
        (";-!", "😮"),
        ("_()_", "🙇"),
        (":+", "🤕"),
        (";8", "🤓"),
    ])
}

impl EmojiDataset {
    fn load() -> Self {
        let shortcodes: HashMap<String, String> =
            serde_json::from_str(&decompress_gz_str(EMOJI_DATA_GZ))
                .expect("embedded emoji-data.json must parse");
        let suggestions: HashMap<String, Vec<String>> =
            serde_json::from_str(&decompress_gz_str(SG_EMO_GZ))
                .expect("embedded sg_emo.json must parse");

        let mut suggestions_lower: Vec<(String, String)> = suggestions
            .keys()
            .map(|k| (k.to_lowercase(), k.clone()))
            .collect();
        suggestions_lower.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        Self {
            shortcodes,
            suggestions,
            suggestions_lower,
            sprite_unicode: build_sprite_unicode_map(),
        }
    }

    /// Resolve a shortcode key to its display Unicode emoji (if mapped directly in
    /// `emoji-data.json` or via Zalo's sprite Unicode fallback).
    pub fn resolve_unicode<'a>(&'a self, code: &str) -> Option<&'a str> {
        if let Some(val) = self.shortcodes.get(code) {
            if val != code {
                return Some(val.as_str());
            }
            let lower = code.to_ascii_lowercase();
            if let Some(&u) = self.sprite_unicode.get(lower.as_str()) {
                return Some(u);
            }
            return Some(val.as_str());
        }
        let lower = code.to_ascii_lowercase();
        if let Some(val) = self.shortcodes.get(&lower) {
            if val != &lower {
                return Some(val.as_str());
            }
            if let Some(&u) = self.sprite_unicode.get(lower.as_str()) {
                return Some(u);
            }
            return Some(val.as_str());
        }
        None
    }
}

/// Access the lazily initialized singleton dataset (zero disk I/O at runtime).
pub fn dataset() -> &'static EmojiDataset {
    DATASET.get_or_init(EmojiDataset::load)
}

pub fn emoji_shortcode_count() -> usize {
    dataset().shortcodes.len()
}

pub fn suggestion_keyword_count() -> usize {
    dataset().suggestions.len()
}

/// Lookup raw authentic `emoji-data.json` value by exact shortcode.
pub fn lookup_shortcode(code: &str) -> Option<&'static str> {
    dataset().shortcodes.get(code).map(|s| s.as_str())
}

/// Expand authentic Zalo PC shortcodes (`:name:`, `/-*`, and whitespace-delimited ASCII emoticons)
/// into Unicode emojis without corrupting URLs or timestamps.
pub fn expand_authentic_shortcodes(text: &str) -> String {
    let ds = dataset();
    let mut out = String::with_capacity(text.len());
    let mut chars = text.char_indices().peekable();
    let mut prev_is_ws_or_start = true;

    while let Some((idx, ch)) = chars.next() {
        if ch == ':' {
            let rest = &text[idx..];
            if let Some(end_rel) = find_colon_shortcode_end(rest) {
                let candidate = &rest[..=end_rel];
                if let Some(resolved) = ds.resolve_unicode(candidate) {
                    out.push_str(resolved);
                    let target = idx + end_rel + 1;
                    while let Some(&(next_idx, _)) = chars.peek() {
                        if next_idx < target {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    prev_is_ws_or_start = false;
                    continue;
                }
            }
        }

        if ch == '/' && prev_is_ws_or_start && text[idx..].starts_with("/-") {
            let rest = &text[idx..];
            let token_len = rest
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | '.' | '!' | '?' | ';' | ')' | ']'))
                .unwrap_or(rest.len());
            let candidate = &rest[..token_len];
            if let Some(resolved) = ds.resolve_unicode(candidate) {
                out.push_str(resolved);
                let target = idx + token_len;
                while let Some(&(next_idx, _)) = chars.peek() {
                    if next_idx < target {
                        chars.next();
                    } else {
                        break;
                    }
                }
                prev_is_ws_or_start = false;
                continue;
            }
        }

        if prev_is_ws_or_start && !ch.is_whitespace() {
            let rest = &text[idx..];
            let token_len = rest.find(char::is_whitespace).unwrap_or(rest.len());
            let candidate = &rest[..token_len];
            if !candidate.contains("://") && ds.shortcodes.contains_key(candidate) {
                if let Some(resolved) = ds.resolve_unicode(candidate) {
                    out.push_str(resolved);
                    let target = idx + token_len;
                    while let Some(&(next_idx, _)) = chars.peek() {
                        if next_idx < target {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    prev_is_ws_or_start = false;
                    continue;
                }
            }
        }

        out.push(ch);
        prev_is_ws_or_start = ch.is_whitespace();
    }

    out
}

fn find_colon_shortcode_end(rest: &str) -> Option<usize> {
    let bytes = rest.as_bytes();
    let max_len = bytes.len().min(64);
    for i in 1..max_len {
        let b = bytes[i];
        if b == b':' {
            return if i >= 2 { Some(i) } else { None };
        }
        if !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'+') {
            return None;
        }
    }
    None
}

/// Suggest emojis for a Vietnamese or English keyword using authentic Zalo PC `sg_emo.json`.
/// Priority order: exact match -> prefix match -> substring match, deduplicated.
pub fn suggest_emojis_for_keyword(query: &str, max_results: usize) -> Vec<String> {
    let trimmed = query.trim();
    if trimmed.is_empty() || max_results == 0 {
        return Vec::new();
    }
    let ds = dataset();
    let q_lower = trimmed.to_lowercase();
    let mut results = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();

    let push_list = |list: &'static [String], out: &mut Vec<String>, seen: &mut HashSet<&'static str>| {
        for emo in list {
            if out.len() >= max_results {
                break;
            }
            if seen.insert(emo.as_str()) {
                out.push(emo.clone());
            }
        }
    };

    if let Some(list) = ds.suggestions.get(trimmed) {
        push_list(list, &mut results, &mut seen);
    }
    if results.len() < max_results && q_lower != trimmed {
        if let Some(list) = ds.suggestions.get(&q_lower) {
            push_list(list, &mut results, &mut seen);
        }
    }

    if results.len() < max_results {
        for (low, orig) in &ds.suggestions_lower {
            if low.starts_with(&q_lower) && low != &q_lower {
                if let Some(list) = ds.suggestions.get(orig) {
                    push_list(list, &mut results, &mut seen);
                }
                if results.len() >= max_results {
                    break;
                }
            }
        }
    }

    if results.len() < max_results {
        for (low, orig) in &ds.suggestions_lower {
            if !low.starts_with(&q_lower) && low.contains(&q_lower) {
                if let Some(list) = ds.suggestions.get(orig) {
                    push_list(list, &mut results, &mut seen);
                }
                if results.len() >= max_results {
                    break;
                }
            }
        }
    }

    results
}

/// List all authentic Zalo `/-*` slash shortcodes paired with their display emoji, sorted by key.
pub fn list_slash_shortcodes() -> Vec<(&'static str, &'static str)> {
    let ds = dataset();
    let mut items: Vec<(&'static str, &'static str)> = ds
        .shortcodes
        .keys()
        .filter(|k| k.starts_with("/-"))
        .map(|k| (k.as_str(), ds.resolve_unicode(k).unwrap_or(k.as_str())))
        .collect();
    items.sort_by(|a, b| a.0.cmp(b.0));
    items
}

/// List all 1,636 authentic Zalo emoji shortcodes paired with their display value, sorted by key.
pub fn list_all_shortcodes() -> Vec<(&'static str, &'static str)> {
    let ds = dataset();
    let mut items: Vec<(&'static str, &'static str)> = ds
        .shortcodes
        .iter()
        .map(|(k, v)| {
            let display = ds.resolve_unicode(k).unwrap_or(v.as_str());
            (k.as_str(), display)
        })
        .collect();
    items.sort_by(|a, b| a.0.cmp(b.0));
    items
}
