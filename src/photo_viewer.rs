//! Native CPUI Photo Viewer Dialog with zoom controls, xdg-open, and live Tesseract OCR.

use cpui::{Bitmap, IconName, Ui};
use std::path::{Path, PathBuf};

#[derive(Default)]
pub struct PhotoViewerState {
    pub path: Option<PathBuf>,
    pub title: String,
    pub zoom: f32,
    pub bitmap: Option<Bitmap>,
    pub ocr_result: String,
    pub status: Option<String>,
}

impl PhotoViewerState {
    pub fn open_file(&mut self, ui: &mut Ui<'_>, path: &Path, title: String) {
        self.path = Some(path.to_path_buf());
        self.title = title;
        self.zoom = 1.0;
        self.ocr_result.clear();
        self.status = None;
        self.bitmap = None;

        match std::fs::read(path).and_then(|b| {
            zalo_native::zimage::decode_bytes_rgba(&b)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
        }) {
            Ok(dec) => {
                self.bitmap = Bitmap::from_rgba(dec.width, dec.height, dec.rgba);
            }
            Err(e) => {
                self.status = Some(format!("Không thể tải ảnh: {e}"));
            }
        }
        ui.open_dialog("photo_viewer");
    }

    pub fn show(&mut self, ui: &mut Ui<'_>) {
        let mut close_now = false;
        let title = format!("Xem ảnh — {}", self.title);

        ui.dialog("photo_viewer").title(title).children(|ui| {
            ui.column().w_fill().gap(10).children(|ui| {
                ui.row().w_fill().gap(6).items_center().flex_wrap().children(|ui| {
                    if ui.button("Phóng").icon(IconName::ZoomIn).small().outline().clicked() {
                        self.zoom = (self.zoom * 1.25).min(3.0);
                    }
                    if ui.button("Thu").icon(IconName::ZoomOut).small().outline().clicked() {
                        self.zoom = (self.zoom / 1.25).max(0.4);
                    }
                    if ui.button("100%").small().outline().clicked() {
                        self.zoom = 1.0;
                    }
                    if ui
                        .button("Trích xuất chữ (OCR)")
                        .icon(IconName::Type)
                        .small()
                        .primary()
                        .clicked()
                    {
                        if let Some(p) = &self.path {
                            match zalo_native::zocr::recognize_image_file(p) {
                                Ok(txt) => {
                                    self.ocr_result = if txt.is_empty() {
                                        "(Không phát hiện văn bản trong ảnh)".into()
                                    } else {
                                        txt
                                    };
                                    self.status = Some("Trích xuất văn bản OCR thành công!".into());
                                }
                                Err(e) => self.status = Some(format!("OCR lỗi: {e}")),
                            }
                        }
                    }
                    if ui
                        .button("Mở ngoài")
                        .icon(IconName::ExternalLink)
                        .small()
                        .outline()
                        .clicked()
                    {
                        if let Some(p) = &self.path {
                            let _ = zalo_native::zfile::open_with_system(&p.to_string_lossy());
                        }
                    }
                });

                if let Some(st) = &self.status {
                    ui.text(st).text_sm().muted();
                }

                if let Some(bmp) = &self.bitmap {
                    let (bw, bh) = bmp.size();
                    let fit = (440.0 / (bw.max(1) as f32)).min(1.0) * self.zoom;
                    let w = (bw as f32 * fit).clamp(80.0, 460.0);
                    let h = (bh as f32 * fit).clamp(60.0, 280.0);
                    ui.scroll()
                        .w_fill()
                        .h(260)
                        .bg_muted()
                        .rounded_md()
                        .p(8)
                        .children(|ui| {
                            ui.row().w_fill().justify_center().children(|ui| {
                                ui.image(bmp).size(w, h);
                            });
                        });
                }

                if !self.ocr_result.is_empty() {
                    ui.row().w_fill().items_center().justify_between().children(|ui| {
                        ui.text("Kết quả Tesseract OCR:").font_semibold().text_sm();
                        if ui.button("Sao chép").icon(IconName::Copy).small().outline().clicked() {
                            ui.copy_text(&self.ocr_result);
                            ui.toast("Đã sao chép văn bản OCR").success();
                        }
                    });
                    ui.textarea(&mut self.ocr_result).multiline(3);
                }

                ui.row().w_fill().justify_end().children(|ui| {
                    if ui.button("Đóng").outline().clicked() {
                        close_now = true;
                    }
                });
            });
        });

        if close_now {
            ui.close_dialog("photo_viewer");
        }
    }
}
