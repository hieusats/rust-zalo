//! Blazing-fast Vietnamese diacritic-insensitive text folding, CamelCase splitting,
//! highlight range computation, snippet centering, and multi-signal contact/group ranking
//! matching Zalo PC 26.11.12's `search-worker`.

/// Returns `true` for Unicode combining diacritical marks that attach to a preceding base char
/// (such as NFD Vietnamese tones, horn, breve, circumflex, and dot-below).
#[inline]
pub fn is_combining_diacritic(ch: char) -> bool {
    matches!(
        ch,
        '\u{0300}'..='\u{036F}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{FE20}'..='\u{FE2F}'
    )
}

/// Returns `true` for Zalo PC's 36 search delimiter characters, whitespace, control characters,
/// and general punctuation (dashes/quotes) while preserving emojis, symbols, and CJK ideographs.
#[inline]
pub fn is_search_delimiter(ch: char) -> bool {
    if ch.is_whitespace() || ch.is_control() {
        return true;
    }
    matches!(
        ch,
        '!' | '@' | '%' | '^' | '-' | '*' | '(' | ')' | '{' | '}' | '+' | '`' | '=' | '<' | '>'
            | '?' | '/' | '\\' | ',' | '.' | ':' | ';' | '\'' | '"' | '&' | '#' | '[' | ']' | '~'
            | '$' | '_' | '|' | '\n' | '\r' | '\t'
            // General punctuation & dashes (explicitly excludes ZWJ U+200D so compound emojis stay intact)
            | '\u{2010}'..='\u{2027}'
            | '\u{2030}'..='\u{205E}'
            | '\u{00AB}' | '\u{00BB}' | '\u{00B7}'
            | '\u{3000}'..='\u{3003}'
            | '\u{3008}'..='\u{3011}'
            | '\u{FF01}'..='\u{FF0F}'
            | '\u{FF1A}'..='\u{FF20}'
            | '\u{FF3B}'..='\u{FF40}'
            | '\u{FF5B}'..='\u{FF65}'
    )
}

#[inline]
fn map_vietnamese_nfc(ch: char) -> Option<char> {
    match ch {
        'á' | 'à' | 'ả' | 'ã' | 'ạ' | 'ă' | 'ắ' | 'ằ' | 'ẳ' | 'ẵ' | 'ặ' | 'â' | 'ấ' | 'ầ'
        | 'ẩ' | 'ẫ' | 'ậ' | 'Á' | 'À' | 'Ả' | 'Ã' | 'Ạ' | 'Ă' | 'Ắ' | 'Ằ' | 'Ẳ' | 'Ẵ' | 'Ặ'
        | 'Â' | 'Ấ' | 'Ầ' | 'Ẩ' | 'Ẫ' | 'Ậ' => Some('a'),
        'é' | 'è' | 'ẻ' | 'ẽ' | 'ẹ' | 'ê' | 'ế' | 'ề' | 'ể' | 'ễ' | 'ệ' | 'É' | 'È' | 'Ẻ'
        | 'Ẽ' | 'Ẹ' | 'Ê' | 'Ế' | 'Ề' | 'Ể' | 'Ễ' | 'Ệ' => Some('e'),
        'í' | 'ì' | 'ỉ' | 'ĩ' | 'ị' | 'Í' | 'Ì' | 'Ỉ' | 'Ĩ' | 'Ị' => Some('i'),
        'ó' | 'ò' | 'ỏ' | 'õ' | 'ọ' | 'ô' | 'ố' | 'ồ' | 'ổ' | 'ỗ' | 'ộ' | 'ơ' | 'ớ' | 'ờ'
        | 'ở' | 'ỡ' | 'ợ' | 'Ó' | 'Ò' | 'Ỏ' | 'Õ' | 'Ọ' | 'Ô' | 'Ố' | 'Ồ' | 'Ổ' | 'Ỗ' | 'Ộ'
        | 'Ơ' | 'Ớ' | 'Ờ' | 'Ở' | 'Ỡ' | 'Ợ' => Some('o'),
        'ú' | 'ù' | 'ủ' | 'ũ' | 'ụ' | 'ư' | 'ứ' | 'ừ' | 'ử' | 'ữ' | 'ự' | 'Ú' | 'Ù' | 'Ủ'
        | 'Ũ' | 'Ụ' | 'Ư' | 'Ứ' | 'Ừ' | 'Ử' | 'Ữ' | 'Ự' => Some('u'),
        'ý' | 'ỳ' | 'ỷ' | 'ỹ' | 'ỵ' | 'Ý' | 'Ỳ' | 'Ỷ' | 'Ỹ' | 'Ỵ' => Some('y'),
        'đ' | 'Đ' => Some('d'),
        _ => None,
    }
}

/// Fold Vietnamese diacritics (both NFC and NFD combining marks) & full Unicode lowercase
/// for instant accent-insensitive search, replacing Zalo PC delimiters with single spaces
/// while preserving emojis and CJK text.
///
/// Examples:
/// - `"Nguyễn Văn Ánh — Điện thoại"` -> `"nguyen van anh dien thoai"`
/// - `"Vie\u{0323}\u{0302}t Nam"` -> `"viet nam"`
/// - `"ÜBER"` -> `"über"`
/// - `"Xin chào 🚀 世界!"` -> `"xin chao 🚀 世界"`
pub fn fold_vietnamese(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last_was_space = true;

    for ch in input.chars() {
        if is_combining_diacritic(ch) {
            continue;
        }
        if let Some(base) = map_vietnamese_nfc(ch) {
            out.push(base);
            last_was_space = false;
        } else if is_search_delimiter(ch) {
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
        } else {
            for lc in ch.to_lowercase() {
                if is_combining_diacritic(lc) {
                    continue;
                }
                if let Some(base) = map_vietnamese_nfc(lc) {
                    out.push(base);
                } else {
                    out.push(lc);
                }
            }
            last_was_space = false;
        }
    }

    if out.ends_with(' ') {
        out.pop();
    }
    out
}

const VI_P_A: u16 = 0x0100;
const VI_P_AW: u16 = 0x0101;
const VI_P_AA: u16 = 0x0102;
const VI_P_B: u16 = 0x0103;
const VI_P_C: u16 = 0x0104;
const VI_P_D: u16 = 0x0105;
const VI_P_DD: u16 = 0x0106;
const VI_P_E: u16 = 0x0107;
const VI_P_EE: u16 = 0x0108;
const VI_P_F: u16 = 0x0109;
const VI_P_G: u16 = 0x010A;
const VI_P_H: u16 = 0x010B;
const VI_P_I: u16 = 0x010C;
const VI_P_J: u16 = 0x010D;
const VI_P_K: u16 = 0x010E;
const VI_P_L: u16 = 0x010F;
const VI_P_M: u16 = 0x0110;
const VI_P_N: u16 = 0x0111;
const VI_P_O: u16 = 0x0112;
const VI_P_OO: u16 = 0x0113;
const VI_P_OW: u16 = 0x0114;
const VI_P_P: u16 = 0x0115;
const VI_P_Q: u16 = 0x0116;
const VI_P_R: u16 = 0x0117;
const VI_P_S: u16 = 0x0118;
const VI_P_T: u16 = 0x0119;
const VI_P_U: u16 = 0x011A;
const VI_P_UW: u16 = 0x011B;
const VI_P_V: u16 = 0x011C;
const VI_P_W: u16 = 0x011D;
const VI_P_X: u16 = 0x011E;
const VI_P_Y: u16 = 0x011F;
const VI_P_Z: u16 = 0x0120;

#[inline]
fn vietnamese_letter_weight(ch: char) -> Option<(u16, u16)> {
    match ch {
        'a' | 'A' => Some((VI_P_A, 0)),
        'à' | 'À' => Some((VI_P_A, 1)),
        'ả' | 'Ả' => Some((VI_P_A, 2)),
        'ã' | 'Ã' => Some((VI_P_A, 3)),
        'á' | 'Á' => Some((VI_P_A, 4)),
        'ạ' | 'Ạ' => Some((VI_P_A, 5)),

        'ă' | 'Ă' => Some((VI_P_AW, 0)),
        'ằ' | 'Ằ' => Some((VI_P_AW, 1)),
        'ẳ' | 'Ẳ' => Some((VI_P_AW, 2)),
        'ẵ' | 'Ẵ' => Some((VI_P_AW, 3)),
        'ắ' | 'Ắ' => Some((VI_P_AW, 4)),
        'ặ' | 'Ặ' => Some((VI_P_AW, 5)),

        'â' | 'Â' => Some((VI_P_AA, 0)),
        'ầ' | 'Ầ' => Some((VI_P_AA, 1)),
        'ẩ' | 'Ẩ' => Some((VI_P_AA, 2)),
        'ẫ' | 'Ẫ' => Some((VI_P_AA, 3)),
        'ấ' | 'Ấ' => Some((VI_P_AA, 4)),
        'ậ' | 'Ậ' => Some((VI_P_AA, 5)),

        'b' | 'B' => Some((VI_P_B, 0)),
        'c' | 'C' => Some((VI_P_C, 0)),
        'd' | 'D' => Some((VI_P_D, 0)),
        'đ' | 'Đ' => Some((VI_P_DD, 0)),

        'e' | 'E' => Some((VI_P_E, 0)),
        'è' | 'È' => Some((VI_P_E, 1)),
        'ẻ' | 'Ẻ' => Some((VI_P_E, 2)),
        'ẽ' | 'Ẽ' => Some((VI_P_E, 3)),
        'é' | 'É' => Some((VI_P_E, 4)),
        'ẹ' | 'Ẹ' => Some((VI_P_E, 5)),

        'ê' | 'Ê' => Some((VI_P_EE, 0)),
        'ề' | 'Ề' => Some((VI_P_EE, 1)),
        'ể' | 'Ể' => Some((VI_P_EE, 2)),
        'ễ' | 'Ễ' => Some((VI_P_EE, 3)),
        'ế' | 'Ế' => Some((VI_P_EE, 4)),
        'ệ' | 'Ệ' => Some((VI_P_EE, 5)),

        'f' | 'F' => Some((VI_P_F, 0)),
        'g' | 'G' => Some((VI_P_G, 0)),
        'h' | 'H' => Some((VI_P_H, 0)),

        'i' | 'I' => Some((VI_P_I, 0)),
        'ì' | 'Ì' => Some((VI_P_I, 1)),
        'ỉ' | 'Ỉ' => Some((VI_P_I, 2)),
        'ĩ' | 'Ĩ' => Some((VI_P_I, 3)),
        'í' | 'Í' => Some((VI_P_I, 4)),
        'ị' | 'Ị' => Some((VI_P_I, 5)),

        'j' | 'J' => Some((VI_P_J, 0)),
        'k' | 'K' => Some((VI_P_K, 0)),
        'l' | 'L' => Some((VI_P_L, 0)),
        'm' | 'M' => Some((VI_P_M, 0)),
        'n' | 'N' => Some((VI_P_N, 0)),

        'o' | 'O' => Some((VI_P_O, 0)),
        'ò' | 'Ò' => Some((VI_P_O, 1)),
        'ỏ' | 'Ỏ' => Some((VI_P_O, 2)),
        'õ' | 'Õ' => Some((VI_P_O, 3)),
        'ó' | 'Ó' => Some((VI_P_O, 4)),
        'ọ' | 'Ọ' => Some((VI_P_O, 5)),

        'ô' | 'Ô' => Some((VI_P_OO, 0)),
        'ồ' | 'Ồ' => Some((VI_P_OO, 1)),
        'ổ' | 'Ổ' => Some((VI_P_OO, 2)),
        'ỗ' | 'Ỗ' => Some((VI_P_OO, 3)),
        'ố' | 'Ố' => Some((VI_P_OO, 4)),
        'ộ' | 'Ộ' => Some((VI_P_OO, 5)),

        'ơ' | 'Ơ' => Some((VI_P_OW, 0)),
        'ờ' | 'Ờ' => Some((VI_P_OW, 1)),
        'ở' | 'Ở' => Some((VI_P_OW, 2)),
        'ỡ' | 'Ỡ' => Some((VI_P_OW, 3)),
        'ớ' | 'Ớ' => Some((VI_P_OW, 4)),
        'ợ' | 'Ợ' => Some((VI_P_OW, 5)),

        'p' | 'P' => Some((VI_P_P, 0)),
        'q' | 'Q' => Some((VI_P_Q, 0)),
        'r' | 'R' => Some((VI_P_R, 0)),
        's' | 'S' => Some((VI_P_S, 0)),
        't' | 'T' => Some((VI_P_T, 0)),

        'u' | 'U' => Some((VI_P_U, 0)),
        'ù' | 'Ù' => Some((VI_P_U, 1)),
        'ủ' | 'Ủ' => Some((VI_P_U, 2)),
        'ũ' | 'Ũ' => Some((VI_P_U, 3)),
        'ú' | 'Ú' => Some((VI_P_U, 4)),
        'ụ' | 'Ụ' => Some((VI_P_U, 5)),

        'ư' | 'Ư' => Some((VI_P_UW, 0)),
        'ừ' | 'Ừ' => Some((VI_P_UW, 1)),
        'ử' | 'Ử' => Some((VI_P_UW, 2)),
        'ữ' | 'Ữ' => Some((VI_P_UW, 3)),
        'ứ' | 'Ứ' => Some((VI_P_UW, 4)),
        'ự' | 'Ự' => Some((VI_P_UW, 5)),

        'v' | 'V' => Some((VI_P_V, 0)),
        'w' | 'W' => Some((VI_P_W, 0)),
        'x' | 'X' => Some((VI_P_X, 0)),

        'y' | 'Y' => Some((VI_P_Y, 0)),
        'ỳ' | 'Ỳ' => Some((VI_P_Y, 1)),
        'ỷ' | 'Ỷ' => Some((VI_P_Y, 2)),
        'ỹ' | 'Ỹ' => Some((VI_P_Y, 3)),
        'ý' | 'Ý' => Some((VI_P_Y, 4)),
        'ỵ' | 'Ỵ' => Some((VI_P_Y, 5)),

        'z' | 'Z' => Some((VI_P_Z, 0)),
        _ => None,
    }
}

/// Multi-level Vietnamese collation sort key matching `localeCompare("vi", { sensitivity: "accent" })`.
pub fn vietnamese_sort_key(input: &str) -> Vec<u16> {
    let mut primary = Vec::with_capacity(input.len() + 1);
    let mut secondary = Vec::with_capacity(input.len());

    for ch in input.chars() {
        if is_combining_diacritic(ch) {
            match ch {
                '\u{0306}' => {
                    if let Some(last) = primary.last_mut() {
                        if *last == VI_P_A {
                            *last = VI_P_AW;
                        }
                    }
                }
                '\u{0302}' => {
                    if let Some(last) = primary.last_mut() {
                        match *last {
                            VI_P_A => *last = VI_P_AA,
                            VI_P_E => *last = VI_P_EE,
                            VI_P_O => *last = VI_P_OO,
                            _ => {}
                        }
                    }
                }
                '\u{031B}' => {
                    if let Some(last) = primary.last_mut() {
                        match *last {
                            VI_P_O => *last = VI_P_OW,
                            VI_P_U => *last = VI_P_UW,
                            _ => {}
                        }
                    }
                }
                '\u{0300}' => {
                    if let Some(last) = secondary.last_mut() {
                        *last = 1;
                    }
                }
                '\u{0309}' => {
                    if let Some(last) = secondary.last_mut() {
                        *last = 2;
                    }
                }
                '\u{0303}' => {
                    if let Some(last) = secondary.last_mut() {
                        *last = 3;
                    }
                }
                '\u{0301}' => {
                    if let Some(last) = secondary.last_mut() {
                        *last = 4;
                    }
                }
                '\u{0323}' => {
                    if let Some(last) = secondary.last_mut() {
                        *last = 5;
                    }
                }
                _ => {}
            }
            continue;
        }

        if let Some((p, s)) = vietnamese_letter_weight(ch) {
            primary.push(p);
            secondary.push(s);
        } else if ch.is_whitespace() {
            primary.push(0x0001);
            secondary.push(0);
        } else if ch.is_ascii_digit() {
            primary.push(0x00A0 + (ch as u16 - b'0' as u16));
            secondary.push(0);
        } else if ch.is_ascii() {
            primary.push(0x0010 + (ch as u16));
            secondary.push(0);
        } else {
            for lc in ch.to_lowercase() {
                if let Some((p, s)) = vietnamese_letter_weight(lc) {
                    primary.push(p);
                    secondary.push(s);
                } else {
                    let cp = lc as u32;
                    if cp <= 0xFBFF {
                        primary.push(0x0200 + cp as u16);
                    } else {
                        primary.push(0xFE00 + (cp >> 16) as u16);
                        primary.push((cp & 0xFFFF) as u16);
                    }
                    secondary.push(0);
                }
            }
        }
    }

    primary.push(0);
    primary.extend_from_slice(&secondary);
    primary
}

/// Insert a space before CamelCase uppercase transitions so compound identifiers and handles
/// match word-prefix search queries (e.g. `"ZaloRust"` -> `"Zalo Rust"`, `"XMLParser"` -> `"XML Parser"`).
pub fn split_camel_case(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len() + 8);
    let mut prev_base: Option<char> = None;

    for (i, &ch) in chars.iter().enumerate() {
        if is_combining_diacritic(ch) {
            out.push(ch);
            continue;
        }

        if ch.is_uppercase() {
            if let Some(prev) = prev_base {
                let next_base = chars[i + 1..]
                    .iter()
                    .copied()
                    .find(|&c| !is_combining_diacritic(c));
                let lower_or_digit_to_upper = prev.is_lowercase() || prev.is_numeric();
                let acronym_boundary =
                    prev.is_uppercase() && next_base.map_or(false, char::is_lowercase);
                if (lower_or_digit_to_upper || acronym_boundary) && !out.ends_with(' ') {
                    out.push(' ');
                }
            }
        }

        out.push(ch);
        prev_base = Some(ch);
    }

    out
}

/// Convert a raw user search query into a safe FTS5 token-prefix AND query (`"nguyen"* AND "van"*`).
pub fn to_fts5_query(raw: &str) -> String {
    let folded = fold_vietnamese(raw);
    folded
        .split_whitespace()
        .filter(|tok| !tok.is_empty())
        .map(|tok| {
            let escaped = tok.replace('"', "\"\"");
            format!("\"{escaped}\"*")
        })
        .collect::<Vec<_>>()
        .join(" AND ")
}

/// Convert a raw user search query into a safe FTS5 exact phrase-prefix query (`"tok1 tok2"*`).
pub fn to_fts5_phrase_query(raw: &str) -> String {
    let folded = fold_vietnamese(raw);
    let tokens: Vec<String> = folded
        .split_whitespace()
        .filter(|tok| !tok.is_empty())
        .map(|tok| tok.replace('"', "\"\""))
        .collect();
    if tokens.is_empty() {
        String::new()
    } else {
        format!("\"{}\"*", tokens.join(" "))
    }
}

struct FoldedWithSpans {
    folded: String,
    folded_byte_offsets: Vec<usize>,
    orig_spans: Vec<(usize, usize)>,
}

fn fold_with_spans(original: &str) -> FoldedWithSpans {
    let mut folded = String::with_capacity(original.len());
    let mut folded_byte_offsets = Vec::with_capacity(original.len());
    let mut orig_spans: Vec<(usize, usize)> = Vec::with_capacity(original.len());
    let mut last_was_space = true;

    for (byte_idx, ch) in original.char_indices() {
        let ch_end = byte_idx + ch.len_utf8();
        if is_combining_diacritic(ch) {
            if let Some(last_span) = orig_spans.last_mut() {
                if !last_was_space {
                    last_span.1 = ch_end;
                }
            }
            continue;
        }

        if let Some(base) = map_vietnamese_nfc(ch) {
            folded_byte_offsets.push(folded.len());
            folded.push(base);
            orig_spans.push((byte_idx, ch_end));
            last_was_space = false;
        } else if is_search_delimiter(ch) {
            if !last_was_space {
                folded_byte_offsets.push(folded.len());
                folded.push(' ');
                orig_spans.push((byte_idx, ch_end));
                last_was_space = true;
            }
        } else {
            for lc in ch.to_lowercase() {
                if is_combining_diacritic(lc) {
                    continue;
                }
                let mapped = map_vietnamese_nfc(lc).unwrap_or(lc);
                folded_byte_offsets.push(folded.len());
                folded.push(mapped);
                orig_spans.push((byte_idx, ch_end));
            }
            last_was_space = false;
        }
    }

    if folded.ends_with(' ') {
        folded.pop();
        folded_byte_offsets.pop();
        orig_spans.pop();
    }

    FoldedWithSpans {
        folded,
        folded_byte_offsets,
        orig_spans,
    }
}

/// Compute sorted, non-overlapping UTF-8 byte ranges `(start, end)` inside `original` that match
/// the diacritic-folded tokens of `query`. Every returned range is guaranteed to align to valid
/// UTF-8 character boundaries (including trailing combining marks).
pub fn compute_highlight_ranges(original: &str, query: &str) -> Vec<(usize, usize)> {
    let q_folded = fold_vietnamese(query);
    let mut tokens: Vec<&str> = Vec::new();
    for tok in q_folded.split_whitespace() {
        if !tok.is_empty() && !tokens.contains(&tok) {
            tokens.push(tok);
        }
    }
    if tokens.is_empty() || original.is_empty() {
        return Vec::new();
    }

    let mapped = fold_with_spans(original);
    if mapped.folded.is_empty() {
        return Vec::new();
    }

    let mut raw_ranges: Vec<(usize, usize)> = Vec::new();
    for tok in tokens {
        let mut cursor = 0usize;
        while cursor < mapped.folded.len() {
            let Some(rel) = mapped.folded[cursor..].find(tok) else {
                break;
            };
            let match_start_b = cursor + rel;
            let match_end_b = match_start_b + tok.len();

            if let Ok(first_char_idx) = mapped.folded_byte_offsets.binary_search(&match_start_b) {
                let end_char_idx = match mapped.folded_byte_offsets.binary_search(&match_end_b) {
                    Ok(idx) => idx,
                    Err(idx) => idx,
                };
                if end_char_idx > first_char_idx && end_char_idx <= mapped.orig_spans.len() {
                    let orig_start = mapped.orig_spans[first_char_idx].0;
                    let orig_end = mapped.orig_spans[end_char_idx - 1].1;
                    if orig_start < orig_end {
                        raw_ranges.push((orig_start, orig_end));
                    }
                }
            }
            cursor = match_end_b;
        }
    }

    if raw_ranges.is_empty() {
        return raw_ranges;
    }

    raw_ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(raw_ranges.len());
    for (s, e) in raw_ranges {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

/// Build a snippet of at most `max_chars` characters centered around the first match of `query`
/// in `original`, adding `"…"` markers when truncated, together with UTF-8 byte highlight ranges
/// relative to the returned snippet.
pub fn make_centered_snippet(
    original: &str,
    query: &str,
    max_chars: usize,
) -> (String, Vec<(usize, usize)>) {
    let mut char_byte_offsets: Vec<usize> = original.char_indices().map(|(i, _)| i).collect();
    let total_chars = char_byte_offsets.len();
    char_byte_offsets.push(original.len());

    if max_chars == 0 || total_chars <= max_chars {
        let ranges = compute_highlight_ranges(original, query);
        return (original.to_string(), ranges);
    }

    let orig_ranges = compute_highlight_ranges(original, query);
    let (win_start, win_end) = if let Some(&(m_start_b, m_end_b)) = orig_ranges.first() {
        let mc_start = char_byte_offsets
            .binary_search(&m_start_b)
            .unwrap_or_else(|i| i.saturating_sub(1));
        let mc_end = char_byte_offsets
            .binary_search(&m_end_b)
            .unwrap_or_else(|i| i.min(total_chars));
        let center = (mc_start + mc_end) / 2;

        let inner_budget = max_chars.saturating_sub(2).max(1);
        let mut start = center.saturating_sub(inner_budget / 2);
        let mut end = (start + inner_budget).min(total_chars);
        if end == total_chars {
            start = total_chars.saturating_sub(inner_budget);
        }
        if mc_start < start {
            start = mc_start;
            end = (start + inner_budget).min(total_chars);
        }
        let need_left = start > 0;
        let need_right = end < total_chars;
        if need_left != need_right {
            let expanded_budget = max_chars.saturating_sub(1).max(1);
            if !need_left {
                end = expanded_budget.min(total_chars);
            } else {
                start = total_chars.saturating_sub(expanded_budget);
            }
        }
        (start, end)
    } else {
        let budget = max_chars.saturating_sub(1).max(1);
        (0, budget.min(total_chars))
    };

    let prefix = if win_start > 0 { "…" } else { "" };
    let suffix = if win_end < total_chars { "…" } else { "" };
    let body = &original[char_byte_offsets[win_start]..char_byte_offsets[win_end]];
    let snippet = format!("{prefix}{body}{suffix}");
    let ranges = compute_highlight_ranges(&snippet, query);
    (snippet, ranges)
}

/// Normalize phone numbers for search comparison: strips punctuation/whitespace and converts
/// Vietnam `+84` / `84` country prefixes (when >= 10 digits) to local leading `0`.
pub fn normalize_phone(raw: &str) -> String {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.starts_with("84") && digits.len() >= 10 {
        format!("0{}", &digits[2..])
    } else {
        digits
    }
}

fn tokens_prefix_in_order(query_tokens: &[&str], candidate_tokens: &[&str]) -> Option<usize> {
    if query_tokens.is_empty() || candidate_tokens.is_empty() {
        return None;
    }
    let mut c_idx = 0usize;
    let mut first_match_pos = None;
    for &qt in query_tokens {
        let mut found = false;
        while c_idx < candidate_tokens.len() {
            if candidate_tokens[c_idx].starts_with(qt) {
                if first_match_pos.is_none() {
                    first_match_pos = Some(c_idx);
                }
                c_idx += 1;
                found = true;
                break;
            }
            c_idx += 1;
        }
        if !found {
            return None;
        }
    }
    first_match_pos
}

fn tokens_prefix_any_order(query_tokens: &[&str], candidate_tokens: &[&str]) -> bool {
    if query_tokens.is_empty() || candidate_tokens.is_empty() {
        return false;
    }
    let mut used = vec![false; candidate_tokens.len()];
    for &qt in query_tokens {
        let mut matched = false;
        for (i, &ct) in candidate_tokens.iter().enumerate() {
            if !used[i] && ct.starts_with(qt) {
                used[i] = true;
                matched = true;
                break;
            }
        }
        if !matched {
            return false;
        }
    }
    true
}

fn score_name_field(raw_query: &str, q_folded: &str, q_tokens: &[&str], candidate: &str) -> Option<i64> {
    let cand_trim = candidate.trim();
    if cand_trim.is_empty() || q_folded.is_empty() {
        return None;
    }

    let c_folded = fold_vietnamese(cand_trim);
    if c_folded.is_empty() {
        return None;
    }
    let c_camel = fold_vietnamese(&split_camel_case(cand_trim));
    let c_tokens: Vec<&str> = c_folded.split_whitespace().collect();
    let c_camel_tokens: Vec<&str> = c_camel.split_whitespace().collect();

    let base: i64 = if c_folded == q_folded || c_camel == q_folded {
        10_000
    } else if c_folded.starts_with(q_folded) || c_camel.starts_with(q_folded) {
        8_000
    } else if let Some(pos) = tokens_prefix_in_order(q_tokens, &c_tokens) {
        if pos == 0 {
            7_200
        } else {
            6_600
        }
    } else if let Some(pos) = tokens_prefix_in_order(q_tokens, &c_camel_tokens) {
        if pos == 0 {
            7_000
        } else {
            6_500
        }
    } else if tokens_prefix_any_order(q_tokens, &c_tokens)
        || tokens_prefix_any_order(q_tokens, &c_camel_tokens)
    {
        5_500
    } else if c_folded.contains(q_folded) || c_camel.contains(q_folded) {
        4_000
    } else if q_tokens
        .iter()
        .all(|t| c_folded.contains(t) || c_camel.contains(t))
    {
        3_000
    } else {
        return None;
    };

    let q_lower: String = raw_query
        .trim()
        .chars()
        .flat_map(|c| c.to_lowercase())
        .collect();
    let c_lower: String = cand_trim
        .chars()
        .flat_map(|c| c.to_lowercase())
        .collect();
    let diacritic_bonus = if !q_lower.is_empty() && q_lower != q_folded && c_lower.contains(&q_lower) {
        1_200
    } else if c_lower == q_lower {
        300
    } else {
        0
    };

    let len_diff = (c_folded.chars().count() as i64 - q_folded.chars().count() as i64).abs();
    let length_bonus = (500 - len_diff * 10).max(0);

    Some(base + diacritic_bonus + length_bonus)
}

/// Multi-signal Zalo PC contact/group search scorer.
///
/// Evaluates:
/// - `primary_name` (display name / group title) with CamelCase word-prefix & Vietnamese folding
/// - `alias` (both alias AND primary displayName remain searchable!)
/// - Exact diacritic bonus & exact length proximity bonus
/// - Phone normalization (`+84` <-> `0`, stripping punctuation)
/// - `member_names` (member-in-group matching, ranked below direct group-name matches)
/// - Recency boost based on `last_interaction_ms` relative to `now_ms`
///
/// Returns `None` if nothing matches, or `Some(score)` where higher scores rank first.
pub fn score_contact_match(
    query: &str,
    primary_name: &str,
    alias: Option<&str>,
    phone: &str,
    member_names: &[&str],
    last_interaction_ms: i64,
    now_ms: i64,
) -> Option<i64> {
    let q_trim = query.trim();
    if q_trim.is_empty() {
        return None;
    }
    let q_folded = fold_vietnamese(q_trim);
    let q_tokens: Vec<&str> = q_folded.split_whitespace().collect();

    let mut best: Option<i64> = None;
    let mut consider = |score: Option<i64>| {
        if let Some(s) = score {
            best = Some(best.map_or(s, |prev| prev.max(s)));
        }
    };

    consider(score_name_field(q_trim, &q_folded, &q_tokens, primary_name));

    if let Some(alias_str) = alias.filter(|a| !a.trim().is_empty()) {
        consider(
            score_name_field(q_trim, &q_folded, &q_tokens, alias_str).map(|s| s + 50),
        );
    }

    let q_phone = normalize_phone(q_trim);
    let p_norm = normalize_phone(phone);
    let query_is_phone_like = q_phone.len() >= 3
        && q_trim
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | ' ' | '.' | '(' | ')'));
    if query_is_phone_like && !p_norm.is_empty() {
        let phone_score = if p_norm == q_phone {
            Some(9_000)
        } else if p_norm.starts_with(&q_phone) {
            Some(7_000)
        } else if p_norm.contains(&q_phone) {
            Some(4_500)
        } else {
            None
        };
        consider(phone_score);
    }

    if !member_names.is_empty() && !q_folded.is_empty() {
        for &member in member_names {
            if let Some(ms) = score_name_field(q_trim, &q_folded, &q_tokens, member) {
                let scaled = (ms * 55) / 100;
                consider(Some(scaled));
            }
        }
    }

    let base_score = best?;

    let recency_boost = if last_interaction_ms > 0 && now_ms >= last_interaction_ms {
        let age_hours = (now_ms - last_interaction_ms) / 3_600_000;
        if age_hours < 1 {
            400
        } else if age_hours < 24 {
            300
        } else if age_hours < 24 * 7 {
            200
        } else if age_hours < 24 * 30 {
            100
        } else if age_hours < 24 * 90 {
            40
        } else {
            0
        }
    } else {
        0
    };

    Some(base_score + recency_boost)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vietnamese_folding() {
        assert_eq!(
            fold_vietnamese("Nguyễn Văn Ánh — Điện thoại 0901!"),
            "nguyen van anh dien thoai 0901"
        );
        assert_eq!(fold_vietnamese("ĐẶNG THỊ PHƯỢNG"), "dang thi phuong");
        assert_eq!(to_fts5_query("điện thoại"), "\"dien\"* AND \"thoai\"*");
    }

    #[test]
    fn test_nfd_unicode_delimiters_and_emoji_cjk() {
        assert_eq!(fold_vietnamese("Vie\u{0323}\u{0302}t Nam"), "viet nam");
        assert_eq!(fold_vietnamese("Đà Nẵng"), "da nang");
        assert_eq!(
            fold_vietnamese("Đa\u{0300} Na\u{0306}\u{0303}ng"),
            "da nang"
        );
        assert_eq!(fold_vietnamese("ÜBER"), "über");
        assert_eq!(fold_vietnamese("ÑOÑO ПРИВЕТ"), "ñoño привет");
        assert_eq!(
            fold_vietnamese("Xin-chào!@🚀#日本語_中文$100%"),
            "xin chao 🚀 日本語 中文 100"
        );
        assert_eq!(to_fts5_phrase_query("báo cáo quý"), "\"bao cao quy\"*");
    }

    #[test]
    fn test_split_camel_case_and_highlights_and_snippet() {
        assert_eq!(split_camel_case("ZaloRust"), "Zalo Rust");
        assert_eq!(split_camel_case("XMLParserV2"), "XML Parser V2");
        assert_eq!(split_camel_case("NguyễnVănÁnh"), "Nguyễn Văn Ánh");

        let nfd_text = "Xin chào Vie\u{0323}\u{0302}t Nam tuyệt vời!";
        let ranges = compute_highlight_ranges(nfd_text, "viet nam");
        assert_eq!(ranges.len(), 2);
        assert_eq!(&nfd_text[ranges[0].0..ranges[0].1], "Vie\u{0323}\u{0302}t");
        assert_eq!(&nfd_text[ranges[1].0..ranges[1].1], "Nam");

        let long_text = "Đây là một đoạn văn bản rất dài nằm ở phần đầu của tin nhắn để kiểm tra cắt đoạn trích dẫn ở giữa có chứa từ khóa Báo cáo hiệu suất Rust cực nhanh và tiếp tục thêm nhiều chữ ở cuối đoạn nữa.";
        let (snippet, s_ranges) = make_centered_snippet(long_text, "bao cao hieu suat", 60);
        assert!(snippet.chars().count() <= 60);
        assert!(snippet.starts_with('…'));
        assert!(snippet.ends_with('…'));
        assert!(snippet.contains("Báo cáo hiệu suất"));
        assert!(!s_ranges.is_empty());
        for (s, e) in s_ranges {
            assert!(snippet.is_char_boundary(s) && snippet.is_char_boundary(e));
        }
    }

    #[test]
    fn test_contact_ranking_multi_signal() {
        let now = 1_700_000_000_000i64;

        let s_camel = score_contact_match("rust", "ZaloRust", None, "", &[], now, now);
        assert!(s_camel.is_some());

        assert!(score_contact_match(
            "sep tong",
            "Nguyễn Văn An",
            Some("Sếp Tổng"),
            "",
            &[],
            now,
            now
        )
        .is_some());
        assert!(score_contact_match(
            "nguyen van an",
            "Nguyễn Văn An",
            Some("Sếp Tổng"),
            "",
            &[],
            now,
            now
        )
        .is_some());

        let s_anh_accent = score_contact_match("Ánh", "Nguyễn Văn Ánh", None, "", &[], now, now)
            .unwrap();
        let s_anh_plain = score_contact_match("Ánh", "Nguyễn Văn Anh", None, "", &[], now, now)
            .unwrap();
        assert!(s_anh_accent > s_anh_plain);

        let s_short = score_contact_match("minh", "Minh", None, "", &[], now, now).unwrap();
        let s_long =
            score_contact_match("minh", "Minh Quân Nguyễn", None, "", &[], now, now).unwrap();
        assert!(s_short > s_long);

        assert!(score_contact_match(
            "+84 912-345-678",
            "Tuấn",
            None,
            "0912345678",
            &[],
            now,
            now
        )
        .is_some());

        let s_direct = score_contact_match(
            "minh tuan",
            "Nguyễn Minh Tuấn",
            None,
            "",
            &[],
            now,
            now,
        )
        .unwrap();
        let s_group_member = score_contact_match(
            "minh tuan",
            "Team Backend",
            None,
            "",
            &["Lê Hoa", "Nguyễn Minh Tuấn"],
            now,
            now,
        )
        .unwrap();
        assert!(s_direct > s_group_member);

        let s_recent = score_contact_match("hoa", "Lê Hoa", None, "", &[], now - 60_000, now)
            .unwrap();
        let s_old = score_contact_match(
            "hoa",
            "Lê Hoa",
            None,
            "",
            &[],
            now - 100 * 86_400_000,
            now,
        )
        .unwrap();
        assert!(s_recent > s_old);
    }

    #[test]
    fn test_vietnamese_sort_key_collation_and_nfd() {
        fn sort_vi<'a>(items: &[&'a str]) -> Vec<&'a str> {
            let mut v = items.to_vec();
            v.sort_by_cached_key(|s| vietnamese_sort_key(s));
            v
        }

        assert_eq!(
            sort_vi(&["Bạ", "Bá", "Bã", "Bả", "Bà", "Ba"]),
            vec!["Ba", "Bà", "Bả", "Bã", "Bá", "Bạ"]
        );
        assert_eq!(
            sort_vi(&["Ân", "Ăn", "Ánh Tuyết", "An Nhiên", "Án", "An"]),
            vec!["An", "Án", "An Nhiên", "Ánh Tuyết", "Ăn", "Ân"]
        );
        assert_eq!(
            sort_vi(&["Đức", "Đan", "Dương", "Dũng"]),
            vec!["Dũng", "Dương", "Đan", "Đức"]
        );
        assert_eq!(
            sort_vi(&["Ở", "Ơ", "Ồ", "Ô", "Ó", "O"]),
            vec!["O", "Ó", "Ô", "Ồ", "Ơ", "Ở"]
        );
        assert_eq!(
            sort_vi(&["Ừ", "Ư", "Ú", "U"]),
            vec!["U", "Ú", "Ư", "Ừ"]
        );
        assert_eq!(
            sort_vi(&["Ề", "Ê", "É", "E"]),
            vec!["E", "É", "Ê", "Ề"]
        );

        assert_eq!(vietnamese_sort_key("a\u{0306}\u{0301}"), vietnamese_sort_key("ắ"));
        assert_eq!(vietnamese_sort_key("e\u{0323}\u{0302}"), vietnamese_sort_key("ệ"));
        assert_eq!(vietnamese_sort_key("u\u{031B}\u{0300}"), vietnamese_sort_key("ừ"));
        assert!(vietnamese_sort_key("Dũng") < vietnamese_sort_key("Đức"));
    }
}
