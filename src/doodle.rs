//! Interactive CPUI Canvas Doodle painter (freehand strokes, Eraser, Undo/Redo, Light/Dark background -> PNG).

use cpui::{Color, IconName, Rect, Ui};
use std::path::{Path, PathBuf};
use zalo_protocol::models::Language;

use crate::theme::bi;

type Stroke = (Option<Color>, f32, Vec<(f32, f32)>);

pub struct DoodleState {
    /// `None` color represents an eraser stroke (rendered using active canvas background).
    pub strokes: Vec<Stroke>,
    pub redo_stack: Vec<Stroke>,
    pub active_color: Color,
    pub brush_size: f32,
    pub eraser: bool,
    pub dark_bg: bool,
    pub drawing: bool,
}

impl Default for DoodleState {
    fn default() -> Self {
        Self {
            strokes: Vec::new(),
            redo_stack: Vec::new(),
            active_color: Color::hex(0x0068FF),
            brush_size: 4.0,
            eraser: false,
            dark_bg: false,
            drawing: false,
        }
    }
}

impl DoodleState {
    fn canvas_bg_color(&self) -> Color {
        if self.dark_bg {
            Color::hex(0x16191D)
        } else {
            Color::hex(0xFFFFFF)
        }
    }

    /// Render the Doodle modal dialog in CPUI. Returns `Some(PathBuf)` when user sends the drawing.
    pub fn show(&mut self, ui: &mut Ui<'_>, save_dir: &Path, lang: Language) -> Option<PathBuf> {
        let mut sent_path = None;
        let mut close_now = false;

        ui.dialog("doodle")
            .title(bi(lang, "Vẽ Doodle Zalo", "Zalo Doodle Painter"))
            .children(|ui| {
                ui.column().w_fill().gap(10).children(|ui| {
                    ui.row().w_fill().gap(4).items_center().flex_wrap().children(|ui| {
                        for hex in [
                            0x0068FF, 0x081B3A, 0xEF4444, 0x22C55E, 0xF59E0B, 0x8B5CF6, 0xFFFFFF,
                        ] {
                            let c = Color::hex(hex);
                            let selected = !self.eraser && self.active_color == c;
                            let (_, resp) = ui
                                .row()
                                .size(19, 19)
                                .rounded_full()
                                .bg(c)
                                .border(
                                    if selected { 2 } else { 1 },
                                    if selected {
                                        Color::hex(0x0068FF)
                                    } else {
                                        Color::hex(0xCBD5E1)
                                    },
                                )
                                .children_with_response(|_| {});
                            if resp.clicked() {
                                self.active_color = c;
                                self.eraser = false;
                            }
                        }

                        let er_btn = ui
                            .button(bi(lang, "Tẩy", "Eraser"))
                            .icon(IconName::Eraser)
                            .small();
                        let er_clicked = if self.eraser {
                            er_btn.primary().clicked()
                        } else {
                            er_btn.outline().clicked()
                        };
                        if er_clicked {
                            self.eraser = !self.eraser;
                        }

                        if ui
                            .button(if self.dark_bg {
                                bi(lang, "Tối", "Dark")
                            } else {
                                bi(lang, "Sáng", "Light")
                            })
                            .icon(if self.dark_bg { IconName::Moon } else { IconName::Sun })
                            .small()
                            .outline()
                            .tooltip(if self.dark_bg {
                                bi(lang, "Nền tối", "Dark BG")
                            } else {
                                bi(lang, "Nền sáng", "Light BG")
                            })
                            .clicked()
                        {
                            self.dark_bg = !self.dark_bg;
                        }

                        ui.spacer();
                        if ui
                            .button(bi(lang, "Hoàn tác", "Undo"))
                            .icon(IconName::Undo)
                            .icon_only()
                            .small()
                            .outline()
                            .tooltip(bi(lang, "Hoàn tác", "Undo"))
                            .disabled(self.strokes.is_empty())
                            .clicked()
                        {
                            if let Some(s) = self.strokes.pop() {
                                self.redo_stack.push(s);
                            }
                        }
                        if ui
                            .button(bi(lang, "Làm lại", "Redo"))
                            .icon(IconName::Redo)
                            .icon_only()
                            .small()
                            .outline()
                            .tooltip(bi(lang, "Làm lại", "Redo"))
                            .disabled(self.redo_stack.is_empty())
                            .clicked()
                        {
                            if let Some(s) = self.redo_stack.pop() {
                                self.strokes.push(s);
                            }
                        }
                        if ui
                            .button(bi(lang, "Xóa", "Clear"))
                            .icon(IconName::Trash)
                            .icon_only()
                            .small()
                            .outline()
                            .tooltip(bi(lang, "Xóa bảng vẽ", "Clear canvas"))
                            .disabled(self.strokes.is_empty())
                            .clicked()
                        {
                            self.strokes.clear();
                            self.redo_stack.clear();
                        }
                    });

                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        ui.text(if self.eraser {
                            bi(lang, "Cỡ tẩy:", "Eraser size:")
                        } else {
                            bi(lang, "Nét bút:", "Brush size:")
                        })
                        .text_sm()
                        .muted();
                        ui.slider(&mut self.brush_size, 2.0..=20.0).w(180);
                        ui.text(format_args!("{:.0} px", self.brush_size))
                            .text_sm()
                            .muted();
                    });

                    let pointer = ui.pointer();
                    let (cw, ch) = (460.0_f32, 280.0_f32);
                    let strokes_snapshot = self.strokes.clone();
                    let bg = self.canvas_bg_color();
                    let border_col = if self.dark_bg {
                        Color::hex(0x334155)
                    } else {
                        Color::hex(0xCBD5E1)
                    };
                    let resp = ui.canvas(cw, ch).paint(move |p| {
                        let (w, h) = p.size();
                        p.rounded(Rect::new(0.0, 0.0, w, h), 8.0, border_col);
                        p.rounded(
                            Rect::new(1.0, 1.0, (w - 2.0).max(0.0), (h - 2.0).max(0.0)),
                            7.0,
                            bg,
                        );
                        for (maybe_color, width, pts) in &strokes_snapshot {
                            let stroke_color = maybe_color.unwrap_or(bg);
                            if is_dot_stroke(pts) {
                                if let Some(&(x, y)) = pts.first() {
                                    let r = (*width * 0.5).max(1.5);
                                    p.rounded(
                                        Rect::new(x - r, y - r, r * 2.0, r * 2.0),
                                        r,
                                        stroke_color,
                                    );
                                }
                            } else {
                                for seg in pts.windows(2) {
                                    p.line(seg[0], seg[1], *width, stroke_color);
                                }
                            }
                        }
                    });

                    let rect = resp.rect();
                    if self.apply_canvas_input(
                        resp.pressed(),
                        resp.clicked(),
                        pointer,
                        rect,
                        cw,
                        ch,
                    ) {
                        ui.waker().wake();
                    }

                    ui.row().w_fill().gap(8).justify_end().children(|ui| {
                        if ui.button(bi(lang, "Đóng", "Close")).outline().clicked() {
                            close_now = true;
                        }
                        if ui
                            .button(bi(lang, "Gửi hình vẽ", "Send Doodle"))
                            .icon(IconName::Send)
                            .primary()
                            .disabled(self.strokes.is_empty())
                            .clicked()
                        {
                            if let Ok(path) = self.rasterize_to_png(cw as u32, ch as u32, save_dir)
                            {
                                sent_path = Some(path);
                                self.strokes.clear();
                                self.redo_stack.clear();
                                close_now = true;
                            }
                        }
                    });
                });
            });

        if close_now {
            ui.close_dialog("doodle");
        }
        sent_path
    }

    fn begin_stroke(&mut self, pt: (f32, f32)) {
        self.redo_stack.clear();
        let col = if self.eraser {
            None
        } else {
            Some(self.active_color)
        };
        let w = if self.eraser {
            (self.brush_size * 1.8).min(32.0)
        } else {
            self.brush_size
        };
        self.strokes.push((col, w, vec![pt]));
    }

    fn apply_canvas_input(
        &mut self,
        pressed: bool,
        clicked: bool,
        pointer: Option<(f32, f32)>,
        rect: Rect,
        cw: f32,
        ch: f32,
    ) -> bool {
        if pressed {
            if let Some((px, py)) = pointer {
                let pt = ((px - rect.x).clamp(0.0, cw), (py - rect.y).clamp(0.0, ch));
                if !self.drawing {
                    self.drawing = true;
                    self.begin_stroke(pt);
                    return true;
                }
                if let Some(last) = self.strokes.last_mut() {
                    return push_stroke_point(&mut last.2, pt);
                }
            }
            false
        } else {
            let mut changed = false;
            if !self.drawing && clicked {
                if let Some((px, py)) = pointer {
                    let pt = ((px - rect.x).clamp(0.0, cw), (py - rect.y).clamp(0.0, ch));
                    self.begin_stroke(pt);
                    changed = true;
                }
            }
            self.drawing = false;
            changed
        }
    }

    fn rasterize_to_png(&self, w: u32, h: u32, save_dir: &Path) -> anyhow::Result<PathBuf> {
        let bg = self.canvas_bg_color();
        let bgr = (bg.r * 255.0).clamp(0.0, 255.0) as u8;
        let bgg = (bg.g * 255.0).clamp(0.0, 255.0) as u8;
        let bgb = (bg.b * 255.0).clamp(0.0, 255.0) as u8;

        let mut rgba = Vec::with_capacity((w * h * 4) as usize);
        for _ in 0..(w * h) {
            rgba.push(bgr);
            rgba.push(bgg);
            rgba.push(bgb);
            rgba.push(255);
        }

        for (maybe_color, width, pts) in &self.strokes {
            let color = maybe_color.unwrap_or(bg);
            let r = (*width * 0.6).max(1.0) as i32;
            let cr = (color.r * 255.0).clamp(0.0, 255.0) as u8;
            let cg = (color.g * 255.0).clamp(0.0, 255.0) as u8;
            let cb = (color.b * 255.0).clamp(0.0, 255.0) as u8;
            let stamp_disc = |buf: &mut [u8], cx: i32, cy: i32| {
                for dy in -r..=r {
                    for dx in -r..=r {
                        if dx * dx + dy * dy <= r * r {
                            let x = cx + dx;
                            let y = cy + dy;
                            if x >= 0 && x < w as i32 && y >= 0 && y < h as i32 {
                                let idx = ((y as u32 * w + x as u32) * 4) as usize;
                                buf[idx] = cr;
                                buf[idx + 1] = cg;
                                buf[idx + 2] = cb;
                                buf[idx + 3] = 255;
                            }
                        }
                    }
                }
            };
            if is_dot_stroke(pts) {
                if let Some(&(x, y)) = pts.first() {
                    stamp_disc(&mut rgba, x as i32, y as i32);
                }
            } else {
                for seg in pts.windows(2) {
                    let (x0, y0) = seg[0];
                    let (x1, y1) = seg[1];
                    let dist = ((x1 - x0).hypot(y1 - y0)).ceil().max(1.0) as i32;
                    for s in 0..=dist {
                        let t = s as f32 / dist as f32;
                        let cx = (x0 + (x1 - x0) * t) as i32;
                        let cy = (y0 + (y1 - y0) * t) as i32;
                        stamp_disc(&mut rgba, cx, cy);
                    }
                }
            }
        }
        let png = zalo_native::zimage::encode_rgba_to_png(w, h, &rgba)?;
        let media_dir = save_dir.join("media");
        std::fs::create_dir_all(&media_dir)?;
        let path = media_dir.join(format!(
            "doodle_{}.png",
            chrono::Utc::now().timestamp_millis()
        ));
        std::fs::write(&path, png)?;
        Ok(path)
    }
}

fn push_stroke_point(pts: &mut Vec<(f32, f32)>, pt: (f32, f32)) -> bool {
    if let Some(&(lx, ly)) = pts.last() {
        let dx = pt.0 - lx;
        let dy = pt.1 - ly;
        if dx * dx + dy * dy < 0.25 {
            return false;
        }
    }
    pts.push(pt);
    true
}

fn is_dot_stroke(pts: &[(f32, f32)]) -> bool {
    match pts.first() {
        None => false,
        Some(&(x0, y0)) => pts
            .iter()
            .all(|&(x, y)| (x - x0).hypot(y - y0) < 0.5),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "zalo_rust_doodle_{label}_{}_{}",
                std::process::id(),
                chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
            ));
            let _ = std::fs::create_dir_all(&dir);
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_repro_doodle_single_point_stroke_rasterizes_visible_dot() {
        let dir = TempDirGuard::new("single_point");
        let mut state = DoodleState::default();
        state.dark_bg = false;
        state.strokes.push((
            Some(Color::hex(0xEF4444)),
            8.0,
            vec![(40.0, 40.0)],
        ));

        let png_path = state.rasterize_to_png(80, 80, &dir.0).unwrap();
        let bytes = std::fs::read(&png_path).unwrap();
        let dec = zalo_native::zimage::decode_bytes_rgba(&bytes).unwrap();
        assert_eq!((dec.width, dec.height), (80, 80));

        let idx = ((40 * 80 + 40) * 4) as usize;
        let (r, g, b) = (dec.rgba[idx], dec.rgba[idx + 1], dec.rgba[idx + 2]);
        assert!(
            r > 200 && g < 100 && b < 100,
            "expected red dot pixel at (40,40) for 1-point stroke, got rgb=({r},{g},{b})"
        );
    }

    #[test]
    fn test_doodle_multiframe_tap_and_subframe_click_stay_dot_strokes() {
        let rect = Rect::new(100.0, 200.0, 460.0, 280.0);
        let mut state = DoodleState::default();

        assert!(state.apply_canvas_input(true, false, Some((150.0, 260.0)), rect, 460.0, 280.0));
        assert!(!state.apply_canvas_input(true, false, Some((150.0, 260.0)), rect, 460.0, 280.0));
        assert!(!state.apply_canvas_input(true, false, Some((150.2, 260.1)), rect, 460.0, 280.0));
        assert!(!state.apply_canvas_input(false, true, Some((150.0, 260.0)), rect, 460.0, 280.0));

        assert_eq!(state.strokes.len(), 1);
        assert_eq!(state.strokes[0].2, vec![(50.0, 60.0)]);
        assert!(is_dot_stroke(&state.strokes[0].2));
        assert!(is_dot_stroke(&[(50.0, 60.0), (50.0, 60.0)]));

        assert!(state.apply_canvas_input(false, true, Some((220.0, 310.0)), rect, 460.0, 280.0));
        assert_eq!(state.strokes.len(), 2);
        assert_eq!(state.strokes[1].2, vec![(120.0, 110.0)]);
        assert!(is_dot_stroke(&state.strokes[1].2));

        assert!(state.apply_canvas_input(true, false, Some((110.0, 210.0)), rect, 460.0, 280.0));
        assert!(state.apply_canvas_input(true, false, Some((160.0, 260.0)), rect, 460.0, 280.0));
        assert!(!state.apply_canvas_input(false, false, Some((160.0, 260.0)), rect, 460.0, 280.0));
        assert_eq!(state.strokes.len(), 3);
        assert!(!is_dot_stroke(&state.strokes[2].2));
    }
}
