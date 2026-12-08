//! Interactive CPUI Canvas Doodle painter (freehand strokes -> PNG attachment).

use cpui::{Color, IconName, Rect, Ui};
use std::path::{Path, PathBuf};

pub struct DoodleState {
    pub strokes: Vec<(Color, f32, Vec<(f32, f32)>)>,
    pub active_color: Color,
    pub brush_size: f32,
    pub drawing: bool,
}

impl Default for DoodleState {
    fn default() -> Self {
        Self {
            strokes: Vec::new(),
            active_color: Color::hex(0x0068FF),
            brush_size: 4.0,
            drawing: false,
        }
    }
}

impl DoodleState {
    /// Render the Doodle modal dialog in CPUI. Returns `Some(PathBuf)` when user sends the drawing.
    pub fn show(&mut self, ui: &mut Ui<'_>, save_dir: &Path) -> Option<PathBuf> {
        let mut sent_path = None;
        let mut close_now = false;

        ui.dialog("doodle").title("Vẽ Doodle Zalo").children(|ui| {
            ui.column().w_fill().gap(10).children(|ui| {
                // Palette + controls
                ui.row().w_fill().gap(6).items_center().children(|ui| {
                    ui.text("Màu:").text_sm().muted();
                    for hex in [0x0068FF, 0x081B3A, 0xEF4444, 0x22C55E, 0xF59E0B, 0x8B5CF6] {
                        let c = Color::hex(hex);
                        let selected = self.active_color == c;
                        let (_, resp) = ui
                            .row()
                            .size(22, 22)
                            .rounded_full()
                            .bg(c)
                            .border(if selected { 2 } else { 1 }, Color::hex(0xFFFFFF))
                            .children_with_response(|_| {});
                        if resp.clicked() {
                            self.active_color = c;
                        }
                    }
                    ui.spacer();
                    if ui.button("Hoàn tác").icon(IconName::Undo).small().outline().clicked() {
                        self.strokes.pop();
                    }
                    if ui.button("Xóa").icon(IconName::Trash).small().outline().clicked() {
                        self.strokes.clear();
                    }
                });

                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text("Nét bút:").text_sm().muted();
                    ui.slider(&mut self.brush_size, 2.0..=14.0).w(180);
                });

                // Interactive CPU canvas
                let pointer = ui.pointer();
                let (cw, ch) = (460.0_f32, 280.0_f32);
                let strokes_snapshot = self.strokes.clone();
                let resp = ui.canvas(cw, ch).paint(move |p| {
                    let (w, h) = p.size();
                    p.rounded(Rect::new(0.0, 0.0, w, h), 8.0, Color::hex(0xFFFFFF));
                    for (color, width, pts) in &strokes_snapshot {
                        for seg in pts.windows(2) {
                            p.line(seg[0], seg[1], *width, *color);
                        }
                    }
                });

                let rect = resp.rect();
                if resp.pressed() {
                    if let Some((px, py)) = pointer {
                        let lx = (px - rect.x).clamp(0.0, cw);
                        let ly = (py - rect.y).clamp(0.0, ch);
                        if !self.drawing {
                            self.drawing = true;
                            self.strokes
                                .push((self.active_color, self.brush_size, vec![(lx, ly)]));
                        } else if let Some(last) = self.strokes.last_mut() {
                            last.2.push((lx, ly));
                        }
                    }
                } else {
                    self.drawing = false;
                }

                ui.row().w_fill().gap(8).justify_end().children(|ui| {
                    if ui.button("Đóng").outline().clicked() {
                        close_now = true;
                    }
                    if ui
                        .button("Gửi hình vẽ")
                        .icon(IconName::Send)
                        .primary()
                        .disabled(self.strokes.is_empty())
                        .clicked()
                    {
                        if let Ok(path) = self.rasterize_to_png(cw as u32, ch as u32, save_dir) {
                            sent_path = Some(path);
                            self.strokes.clear();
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

    fn rasterize_to_png(&self, w: u32, h: u32, save_dir: &Path) -> anyhow::Result<PathBuf> {
        let mut rgba = vec![255u8; (w * h * 4) as usize];
        for (color, width, pts) in &self.strokes {
            let r = (*width * 0.6).max(1.0) as i32;
            let cr = (color.r * 255.0).clamp(0.0, 255.0) as u8;
            let cg = (color.g * 255.0).clamp(0.0, 255.0) as u8;
            let cb = (color.b * 255.0).clamp(0.0, 255.0) as u8;
            for seg in pts.windows(2) {
                let (x0, y0) = seg[0];
                let (x1, y1) = seg[1];
                let dist = ((x1 - x0).hypot(y1 - y0)).ceil().max(1.0) as i32;
                for s in 0..=dist {
                    let t = s as f32 / dist as f32;
                    let cx = (x0 + (x1 - x0) * t) as i32;
                    let cy = (y0 + (y1 - y0) * t) as i32;
                    for dy in -r..=r {
                        for dx in -r..=r {
                            if dx * dx + dy * dy <= r * r {
                                let x = cx + dx;
                                let y = cy + dy;
                                if x >= 0 && x < w as i32 && y >= 0 && y < h as i32 {
                                    let idx = ((y as u32 * w + x as u32) * 4) as usize;
                                    rgba[idx] = cr;
                                    rgba[idx + 1] = cg;
                                    rgba[idx + 2] = cb;
                                    rgba[idx + 3] = 255;
                                }
                            }
                        }
                    }
                }
            }
        }
        let png = zalo_native::zimage::encode_rgba_to_png(w, h, &rgba)?;
        let media_dir = save_dir.join("media");
        std::fs::create_dir_all(&media_dir)?;
        let path = media_dir.join(format!("doodle_{}.png", chrono::Utc::now().timestamp_millis()));
        std::fs::write(&path, png)?;
        Ok(path)
    }
}
