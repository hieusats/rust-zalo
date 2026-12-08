//! Native CPUI Photo Viewer Dialog with true 25%-300% scrollable zoom, 90° pixel rotation,
//! conversation photo carousel (Prev/Next), Copy Image, Save As, and non-blocking async Tesseract OCR.

use cpui::{Bitmap, ClipboardImage, FileDialog, IconName, Ui};
use std::path::{Path, PathBuf};
use zalo_protocol::models::Language;

use crate::theme::bi;

/// Deferred async actions emitted by `PhotoViewerState::show` so the UI thread NEVER blocks.
pub enum PhotoViewerAction {
    RunAsyncOcr(PathBuf),
}

#[derive(Default)]
pub struct PhotoViewerState {
    pub path: Option<PathBuf>,
    pub title: String,
    pub zoom: f32,
    pub rotation_deg: u16,
    pub raw_rgba: Option<(u32, u32, Vec<u8>)>,
    pub bitmap: Option<Bitmap>,
    pub carousel: Vec<(PathBuf, String)>,
    pub carousel_idx: usize,
    pub ocr_loading: bool,
    pub ocr_result: String,
    pub ocr_missing_vie: bool,
    pub status: Option<String>,
}

impl PhotoViewerState {
    /// Open a photo along with the full photo carousel from the active conversation.
    pub fn open_file_with_carousel(
        &mut self,
        ui: &mut Ui<'_>,
        path: &Path,
        title: String,
        carousel: Vec<(PathBuf, String)>,
        lang: Language,
    ) {
        self.carousel = if carousel.is_empty() {
            vec![(path.to_path_buf(), title.clone())]
        } else {
            carousel
        };
        self.carousel_idx = self
            .carousel
            .iter()
            .position(|(p, _)| p == path)
            .unwrap_or(0);
        self.load_current(path, title, lang);
        ui.open_dialog("photo_viewer");
    }

    pub fn open_file(&mut self, ui: &mut Ui<'_>, path: &Path, title: String, lang: Language) {
        self.open_file_with_carousel(ui, path, title, vec![], lang);
    }

    fn load_current(&mut self, path: &Path, title: String, lang: Language) {
        self.path = Some(path.to_path_buf());
        self.title = title;
        self.zoom = 1.0;
        self.rotation_deg = 0;
        self.ocr_loading = false;
        self.ocr_result.clear();
        self.ocr_missing_vie = false;
        self.status = None;
        self.raw_rgba = None;
        self.bitmap = None;

        match std::fs::read(path).and_then(|b| {
            zalo_native::zimage::decode_bytes_rgba(&b)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
        }) {
            Ok(dec) => {
                self.bitmap = Bitmap::from_rgba(dec.width, dec.height, dec.rgba.clone());
                self.raw_rgba = Some((dec.width, dec.height, dec.rgba));
            }
            Err(e) => {
                self.status = Some(format!(
                    "{}: {e}",
                    bi(lang, "Không thể tải ảnh", "Failed to load image")
                ));
            }
        }
    }

    fn rotate_by(&mut self, delta_deg: i32) {
        self.rotation_deg = ((self.rotation_deg as i32 + delta_deg).rem_euclid(360)) as u16;
        if let Some((w, h, rgba)) = &self.raw_rgba {
            let (rw, rh, rotated) = rotate_rgba(*w, *h, rgba, self.rotation_deg);
            self.bitmap = Bitmap::from_rgba(rw, rh, rotated);
        }
    }

    pub fn apply_async_ocr_result(
        &mut self,
        path: &Path,
        result: Result<zalo_native::zocr::OcrResult, String>,
        lang: Language,
    ) {
        if self.path.as_deref() != Some(path) {
            return;
        }
        self.ocr_loading = false;
        match result {
            Ok(ocr) => {
                self.ocr_missing_vie = ocr.missing_vietnamese_pack;
                self.ocr_result = if ocr.full_text.trim().is_empty() {
                    bi(
                        lang,
                        "(Không phát hiện văn bản trong ảnh)",
                        "(No text detected in image)",
                    )
                    .to_string()
                } else {
                    ocr.full_text
                };
                self.status = Some(if ocr.missing_vietnamese_pack {
                    format!(
                        "{} ({}) — {}",
                        bi(lang, "OCR hoàn tất", "OCR complete"),
                        ocr.language_used,
                        bi(
                            lang,
                            "Thiếu gói tiếng Việt (tesseract-data-vie)",
                            "Vietnamese OCR pack missing (tesseract-data-vie)"
                        )
                    )
                } else {
                    format!(
                        "{} ({})",
                        bi(lang, "Trích xuất văn bản OCR thành công!", "OCR extraction complete!"),
                        ocr.language_used
                    )
                });
            }
            Err(e) => {
                self.status = Some(format!(
                    "{}: {e}",
                    bi(lang, "OCR lỗi", "OCR error")
                ));
            }
        }
    }

    pub fn show(
        &mut self,
        ui: &mut Ui<'_>,
        lang: Language,
        download_dir: &str,
    ) -> Option<PhotoViewerAction> {
        let mut close_now = false;
        let mut action: Option<PhotoViewerAction> = None;

        if let Some([dest]) = ui.file_dialog_result("photo_save_as") {
            let dest_path = dest.clone();
            if let Some(src) = &self.path {
                match std::fs::copy(src, &dest_path) {
                    Ok(_) => {
                        self.status = Some(format!(
                            "{}: {}",
                            bi(lang, "Đã lưu ảnh tại", "Saved image to"),
                            dest_path.display()
                        ));
                        ui.toast(bi(lang, "Đã lưu ảnh!", "Image saved!")).success();
                    }
                    Err(e) => {
                        self.status = Some(format!(
                            "{}: {e}",
                            bi(lang, "Lỗi lưu ảnh", "Save failed")
                        ));
                    }
                }
            }
        }

        let counter_suffix = if self.carousel.len() > 1 {
            format!(" ({}/{})", self.carousel_idx + 1, self.carousel.len())
        } else {
            String::new()
        };
        let title = format!(
            "{} — {}{}",
            bi(lang, "Xem ảnh", "Photo Viewer"),
            self.title,
            counter_suffix
        );

        ui.dialog("photo_viewer").title(title).children(|ui| {
            ui.column().w_fill().gap(10).children(|ui| {
                ui.row().w_fill().gap(5).items_center().flex_wrap().children(|ui| {
                    if self.carousel.len() > 1 {
                        if ui
                            .button(bi(lang, "Trước", "Prev"))
                            .icon(IconName::ChevronLeft)
                            .small()
                            .outline()
                            .disabled(self.carousel_idx == 0)
                            .clicked()
                        {
                            self.carousel_idx -= 1;
                            let (p, t) = self.carousel[self.carousel_idx].clone();
                            self.load_current(&p, t, lang);
                        }
                        if ui
                            .button(bi(lang, "Sau", "Next"))
                            .icon(IconName::ChevronRight)
                            .small()
                            .outline()
                            .disabled(self.carousel_idx + 1 >= self.carousel.len())
                            .clicked()
                        {
                            self.carousel_idx += 1;
                            let (p, t) = self.carousel[self.carousel_idx].clone();
                            self.load_current(&p, t, lang);
                        }
                    }

                    if ui
                        .button(bi(lang, "Phóng", "Zoom +"))
                        .icon(IconName::ZoomIn)
                        .small()
                        .outline()
                        .clicked()
                    {
                        self.zoom = (self.zoom * 1.25).min(3.0);
                    }
                    if ui
                        .button(bi(lang, "Thu", "Zoom -"))
                        .icon(IconName::ZoomOut)
                        .small()
                        .outline()
                        .clicked()
                    {
                        self.zoom = (self.zoom / 1.25).max(0.25);
                    }
                    if ui
                        .button(format!("{:.0}%", self.zoom * 100.0))
                        .small()
                        .outline()
                        .clicked()
                    {
                        self.zoom = 1.0;
                    }

                    if ui
                        .button(bi(lang, "Xoay trái", "Rotate L"))
                        .icon(IconName::RotateCcw)
                        .icon_only()
                        .small()
                        .outline()
                        .tooltip(bi(lang, "Xoay trái 90°", "Rotate left 90°"))
                        .clicked()
                    {
                        self.rotate_by(-90);
                    }
                    if ui
                        .button(bi(lang, "Xoay phải", "Rotate R"))
                        .icon(IconName::Refresh)
                        .icon_only()
                        .small()
                        .outline()
                        .tooltip(bi(lang, "Xoay phải 90°", "Rotate right 90°"))
                        .clicked()
                    {
                        self.rotate_by(90);
                    }

                    if ui
                        .button(bi(lang, "Chép ảnh", "Copy"))
                        .icon(IconName::Copy)
                        .small()
                        .outline()
                        .disabled(self.bitmap.is_none())
                        .clicked()
                    {
                        if let Some(bmp) = &self.bitmap {
                            if let Some(img) = ClipboardImage::from_bitmap(bmp) {
                                ui.copy_image(img);
                                ui.toast(bi(
                                    lang,
                                    "Đã sao chép ảnh vào clipboard!",
                                    "Image copied to clipboard!",
                                ))
                                .success();
                            }
                        }
                    }

                    if ui
                        .button(bi(lang, "Lưu thành...", "Save As"))
                        .icon(IconName::Save)
                        .small()
                        .outline()
                        .disabled(self.path.is_none())
                        .clicked()
                    {
                        let default_dir = if download_dir.is_empty() {
                            dirs::download_dir().unwrap_or_else(|| PathBuf::from("."))
                        } else {
                            PathBuf::from(download_dir)
                        };
                        let fname = self
                            .path
                            .as_ref()
                            .and_then(|p| p.file_name())
                            .and_then(|n| n.to_str())
                            .unwrap_or("photo.png")
                            .to_string();
                        ui.show_file_dialog(
                            "photo_save_as",
                            FileDialog::save_file()
                                .title(bi(lang, "Lưu ảnh Zalo", "Save Zalo Photo"))
                                .directory(default_dir)
                                .file_name(fname),
                        );
                    }

                    if ui
                        .button(if self.ocr_loading {
                            bi(lang, "Đang OCR...", "OCR Running...")
                        } else {
                            bi(lang, "Trích xuất chữ (OCR)", "Extract Text (OCR)")
                        })
                        .icon(IconName::Type)
                        .small()
                        .primary()
                        .disabled(self.ocr_loading || self.path.is_none())
                        .clicked()
                    {
                        if let Some(p) = self.path.clone() {
                            self.ocr_loading = true;
                            self.status = Some(
                                bi(
                                    lang,
                                    "Đang chạy Tesseract OCR ở nền...",
                                    "Running Tesseract OCR in background...",
                                )
                                .to_string(),
                            );
                            action = Some(PhotoViewerAction::RunAsyncOcr(p));
                        }
                    }

                    if ui
                        .button(bi(lang, "Mở ngoài", "Open External"))
                        .icon(IconName::ExternalLink)
                        .icon_only()
                        .small()
                        .outline()
                        .tooltip(bi(lang, "Mở bằng ứng dụng ngoài", "Open externally"))
                        .clicked()
                    {
                        if let Some(p) = &self.path {
                            let _ = zalo_native::zfile::open_with_system(&p.to_string_lossy());
                        }
                    }
                });

                if self.ocr_loading {
                    ui.row().gap(6).items_center().children(|ui| {
                        ui.spinner();
                        ui.text(bi(
                            lang,
                            "Đang nhận diện văn bản (không làm treo giao diện)...",
                            "Recognizing text asynchronously...",
                        ))
                        .text_sm()
                        .muted();
                    });
                } else if let Some(st) = &self.status {
                    ui.text(st).text_sm().muted();
                }

                if let Some(bmp) = &self.bitmap {
                    let (bw, bh) = bmp.size();
                    let base_fit = (460.0 / (bw.max(1) as f32))
                        .min(300.0 / (bh.max(1) as f32))
                        .min(1.0);
                    let scale = base_fit * self.zoom.clamp(0.25, 3.0);
                    let w = (bw as f32 * scale).max(32.0);
                    let h = (bh as f32 * scale).max(32.0);
                    ui.scroll()
                        .both_axes()
                        .w_fill()
                        .h(320)
                        .bg_muted()
                        .rounded_md()
                        .p(8)
                        .children(|ui| {
                            ui.row()
                                .min_w(w)
                                .min_h(h)
                                .center()
                                .children(|ui| {
                                    ui.image(bmp).size(w, h);
                                });
                        });
                }

                if !self.ocr_result.is_empty() {
                    ui.row().w_fill().items_center().justify_between().children(|ui| {
                        ui.text(bi(lang, "Kết quả Tesseract OCR:", "Tesseract OCR Result:"))
                            .font_semibold()
                            .text_sm();
                        if ui
                            .button(bi(lang, "Sao chép", "Copy"))
                            .icon(IconName::Copy)
                            .small()
                            .outline()
                            .clicked()
                        {
                            ui.copy_text(&self.ocr_result);
                            ui.toast(bi(lang, "Đã sao chép văn bản OCR", "OCR text copied"))
                                .success();
                        }
                    });
                    ui.textarea(&mut self.ocr_result).multiline(3);
                }

                ui.row().w_fill().justify_end().children(|ui| {
                    if ui.button(bi(lang, "Đóng", "Close")).outline().clicked() {
                        close_now = true;
                    }
                });
            });
        });

        if close_now {
            ui.close_dialog("photo_viewer");
        }
        action
    }
}

fn rotate_rgba(w: u32, h: u32, src: &[u8], deg: u16) -> (u32, u32, Vec<u8>) {
    let w_usize = w as usize;
    let h_usize = h as usize;
    if src.len() < w_usize * h_usize * 4 {
        return (w, h, src.to_vec());
    }
    match deg % 360 {
        0 => (w, h, src.to_vec()),
        90 => {
            let (nw, nh) = (h_usize, w_usize);
            let mut dst = vec![0u8; nw * nh * 4];
            for y in 0..h_usize {
                for x in 0..w_usize {
                    let nx = h_usize - 1 - y;
                    let ny = x;
                    let si = (y * w_usize + x) * 4;
                    let di = (ny * nw + nx) * 4;
                    dst[di..di + 4].copy_from_slice(&src[si..si + 4]);
                }
            }
            (h, w, dst)
        }
        180 => {
            let mut dst = vec![0u8; w_usize * h_usize * 4];
            for y in 0..h_usize {
                for x in 0..w_usize {
                    let nx = w_usize - 1 - x;
                    let ny = h_usize - 1 - y;
                    let si = (y * w_usize + x) * 4;
                    let di = (ny * w_usize + nx) * 4;
                    dst[di..di + 4].copy_from_slice(&src[si..si + 4]);
                }
            }
            (w, h, dst)
        }
        270 => {
            let (nw, nh) = (h_usize, w_usize);
            let mut dst = vec![0u8; nw * nh * 4];
            for y in 0..h_usize {
                for x in 0..w_usize {
                    let nx = y;
                    let ny = w_usize - 1 - x;
                    let si = (y * w_usize + x) * 4;
                    let di = (ny * nw + nx) * 4;
                    dst[di..di + 4].copy_from_slice(&src[si..si + 4]);
                }
            }
            (h, w, dst)
        }
        _ => (w, h, src.to_vec()),
    }
}
