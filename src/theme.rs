//! Zalo PC 26.11.12 CPUI themes (recovered CSS design tokens), palette helpers,
//! bilingual VI/EN i18n utilities, avatar renderer (CDN bitmap + initials fallback), and time formatters.

use chrono::{Local, TimeZone};
use cpui::{Bitmap, Color, Theme, Ui};
use zalo_protocol::models::{AppTheme, Language};

/// Bilingual inline lookup helper backed by the active `Language`.
#[inline]
pub fn bi(lang: Language, vi: &'static str, en: &'static str) -> &'static str {
    match lang {
        Language::Vietnamese => vi,
        Language::English => en,
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ZaloColors {
    pub rail_bg: Color,
    pub rail_active: Color,
    pub sidebar_bg: Color,
    pub chat_bg: Color,
    pub panel_bg: Color,
    pub surface: Color,
    pub border: Color,
    pub primary: Color,
    pub link_text: Color,
    pub bubble_out: Color,
    pub bubble_out_card: Color,
    pub bubble_out_muted: Color,
    pub bubble_in: Color,
    pub text_primary: Color,
    pub text_secondary: Color,
    pub danger: Color,
    pub star: Color,
    pub online: Color,
    pub e2ee: Color,
    pub warning: Color,
    pub highlight_bg: Color,
}

impl ZaloColors {
    pub fn for_theme(theme: AppTheme) -> Self {
        match theme {
            AppTheme::Light => Self {
                rail_bg: Color::hex(0x0068FF),
                rail_active: Color::hex(0x0052CC),
                sidebar_bg: Color::hex(0xFFFFFF),
                chat_bg: Color::hex(0xEBEEF5),
                panel_bg: Color::hex(0xFFFFFF),
                surface: Color::hex(0xF6F7F9),
                border: Color::hex(0xE5E7EB),
                primary: Color::hex(0x0068FF),
                link_text: Color::hex(0x0068FF),
                bubble_out: Color::hex(0xE5F1FF),
                bubble_out_card: Color::hex(0xF6F9FF),
                bubble_out_muted: Color::hex(0x5A6981),
                bubble_in: Color::hex(0xFFFFFF),
                text_primary: Color::hex(0x081B3A),
                text_secondary: Color::hex(0x5A6981),
                danger: Color::hex(0xD91B1B),
                star: Color::hex(0xE0AC00),
                online: Color::hex(0x22C55E),
                e2ee: Color::hex(0x16A34A),
                warning: Color::hex(0xD97706),
                highlight_bg: Color::hex(0xFEF3C7),
            },
            AppTheme::Dark => Self {
                rail_bg: Color::hex(0x1D2025),
                rail_active: Color::hex(0x0068FF),
                sidebar_bg: Color::hex(0x16191D),
                chat_bg: Color::hex(0x121416),
                panel_bg: Color::hex(0x16191D),
                surface: Color::hex(0x22262B),
                border: Color::hex(0x2C323A),
                primary: Color::hex(0x3384FF),
                link_text: Color::hex(0x7CC0FF),
                bubble_out: Color::hex(0x00378A),
                bubble_out_card: Color::hex(0x0B285C),
                bubble_out_muted: Color::hex(0xB8D4FA),
                bubble_in: Color::hex(0x22262B),
                text_primary: Color::hex(0xDFE2E7),
                text_secondary: Color::hex(0x9FACBC),
                danger: Color::hex(0xEF4444),
                star: Color::hex(0xFAC000),
                online: Color::hex(0x22C55E),
                e2ee: Color::hex(0x4ADE80),
                warning: Color::hex(0xF59E0B),
                highlight_bg: Color::hex(0x422006),
            },
        }
    }
}

pub fn build_cpui_themes() -> (Theme, Theme) {
    let light = Theme {
        background: Color::hex(0xFFFFFF),
        foreground: Color::hex(0x081B3A),
        surface: Color::hex(0xFFFFFF),
        muted: Color::hex(0xF1F2F4),
        muted_foreground: Color::hex(0x5A6981),
        border: Color::hex(0xE5E7EB),
        border_strong: Color::hex(0xC6CAD2),
        accent: Color::hex(0x0068FF),
        accent_hover: Color::hex(0x005AE0),
        accent_active: Color::hex(0x0045AD),
        accent_foreground: Color::hex(0xFFFFFF),
        danger: Color::hex(0xD91B1B),
        radius: 8.0,
        radius_lg: 12.0,
        ..Theme::light()
    };

    let dark = Theme {
        background: Color::hex(0x121416),
        foreground: Color::hex(0xDFE2E7),
        surface: Color::hex(0x1D2025),
        muted: Color::hex(0x22262B),
        muted_foreground: Color::hex(0x9FACBC),
        border: Color::hex(0x2C323A),
        border_strong: Color::hex(0x454E59),
        accent: Color::hex(0x3384FF),
        accent_hover: Color::hex(0x0068FF),
        accent_active: Color::hex(0x005AE0),
        accent_foreground: Color::hex(0xFFFFFF),
        danger: Color::hex(0xEF4444),
        radius: 8.0,
        radius_lg: 12.0,
        ..Theme::dark()
    };

    (light, dark)
}

pub fn color_from_rgb(rgb: [u8; 3]) -> Color {
    Color::hex(((rgb[0] as u32) << 16) | ((rgb[1] as u32) << 8) | (rgb[2] as u32))
}

pub fn avatar_color_for(seed: &str) -> Color {
    const PALETTE: &[u32] = &[
        0x0068FF, 0x0EA5E9, 0x10B981, 0xF59E0B, 0xEF4444, 0x8B5CF6, 0xEC4899, 0x14B8A6,
    ];
    let hash = seed
        .bytes()
        .fold(0usize, |acc, b| acc.wrapping_mul(31).wrapping_add(b as usize));
    Color::hex(PALETTE[hash % PALETTE.len()])
}

pub fn initials_for(name: &str) -> String {
    let parts: Vec<&str> = name.split_whitespace().collect();
    if parts.is_empty() {
        return "Z".into();
    }
    if parts.len() == 1 {
        return parts[0].chars().take(2).collect::<String>().to_uppercase();
    }
    let first = parts.first().and_then(|s| s.chars().next()).unwrap_or('Z');
    let last = parts.last().and_then(|s| s.chars().next()).unwrap_or('L');
    format!("{first}{last}").to_uppercase()
}

/// Crisp circular Zalo avatar: renders downloaded CDN avatar bitmap when available,
/// falling back to deterministic vibrant color + white initials, with optional online dot.
#[allow(clippy::too_many_arguments)]
pub fn zalo_avatar_with_bitmap(
    ui: &mut Ui<'_>,
    seed: &str,
    title: &str,
    diameter: f32,
    is_online: bool,
    is_cloud: bool,
    avatar_bmp: Option<&Bitmap>,
    colors: &ZaloColors,
) {
    let bg = if is_cloud {
        colors.primary
    } else {
        avatar_color_for(seed)
    };
    ui.stack().size(diameter, diameter).children(|ui| {
        if let Some(bmp) = avatar_bmp {
            if !is_cloud {
                ui.row()
                    .size(diameter, diameter)
                    .rounded_full()
                    .overflow_hidden()
                    .bg(bg)
                    .center()
                    .children(|ui| {
                        ui.image(bmp).size(diameter, diameter);
                    });
            } else {
                render_initials_avatar(ui, title, diameter, bg, true);
            }
        } else {
            render_initials_avatar(ui, title, diameter, bg, is_cloud);
        }

        if is_online && !is_cloud {
            let dot = (diameter * 0.28).clamp(8.0, 12.0);
            let off = diameter - dot + 1.0;
            ui.row()
                .size(dot, dot)
                .rounded_full()
                .bg(colors.online)
                .border(2, colors.sidebar_bg)
                .offset(off, off);
        }
    });
}

fn render_initials_avatar(
    ui: &mut Ui<'_>,
    title: &str,
    diameter: f32,
    bg: Color,
    is_cloud: bool,
) {
    ui.row()
        .size(diameter, diameter)
        .rounded_full()
        .bg(bg)
        .center()
        .children(|ui| {
            if is_cloud {
                ui.icon(cpui::IconName::Cloud)
                    .size(diameter * 0.52)
                    .text_color(Color::hex(0xFFFFFF));
            } else {
                ui.text(initials_for(title))
                    .text_size(diameter * 0.38)
                    .font_semibold()
                    .text_color(Color::hex(0xFFFFFF));
            }
        });
}

/// Crisp circular Zalo avatar with deterministic vibrant color, white initials, and online dot.
pub fn zalo_avatar(
    ui: &mut Ui<'_>,
    seed: &str,
    title: &str,
    diameter: f32,
    is_online: bool,
    is_cloud: bool,
    colors: &ZaloColors,
) {
    zalo_avatar_with_bitmap(ui, seed, title, diameter, is_online, is_cloud, None, colors);
}

pub fn status_dot(ui: &mut Ui<'_>, color: Color, size: f32) {
    ui.row().size(size, size).rounded_full().bg(color);
}

pub fn format_short_time(ts_ms: i64) -> String {
    if ts_ms <= 0 {
        return String::new();
    }
    match Local.timestamp_millis_opt(ts_ms).single() {
        Some(dt) => dt.format("%H:%M").to_string(),
        None => String::new(),
    }
}

pub fn format_full_time(ts_ms: i64) -> String {
    if ts_ms <= 0 {
        return String::new();
    }
    match Local.timestamp_millis_opt(ts_ms).single() {
        Some(dt) => dt.format("%d/%m/%Y %H:%M").to_string(),
        None => String::new(),
    }
}

/// Return a localized date divider label (`Today` / `Yesterday` / `dd/MM/yyyy`).
pub fn format_date_divider(ts_ms: i64, lang: Language) -> String {
    if ts_ms <= 0 {
        return String::new();
    }
    let Some(dt) = Local.timestamp_millis_opt(ts_ms).single() else {
        return String::new();
    };
    let today = Local::now().date_naive();
    let msg_date = dt.date_naive();
    let diff_days = (today - msg_date).num_days();
    if diff_days == 0 {
        bi(lang, "Hôm nay", "Today").to_string()
    } else if diff_days == 1 {
        bi(lang, "Hôm qua", "Yesterday").to_string()
    } else {
        dt.format("%d/%m/%Y").to_string()
    }
}

/// Calendar day key `(year, month, day)` for grouping date dividers.
pub fn local_day_key(ts_ms: i64) -> Option<(i32, u32, u32)> {
    use chrono::Datelike;
    let dt = Local.timestamp_millis_opt(ts_ms).single()?;
    Some((dt.year(), dt.month(), dt.day()))
}

pub fn format_due_date(ts_ms: i64, lang: Language) -> String {
    if ts_ms <= 0 {
        return String::new();
    }
    let Some(dt) = Local.timestamp_millis_opt(ts_ms).single() else {
        return String::new();
    };
    let today = Local::now().date_naive();
    let due_date = dt.date_naive();
    let diff = (due_date - today).num_days();
    let hm = dt.format("%H:%M");
    if diff == 0 {
        format!("{} {hm}", bi(lang, "Hôm nay", "Today"))
    } else if diff == 1 {
        format!("{} {hm}", bi(lang, "Ngày mai", "Tomorrow"))
    } else {
        dt.format("%d/%m %H:%M").to_string()
    }
}

pub fn truncate_str(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}
