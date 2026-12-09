//! Native CPUI Photo Viewer Dialog with true 25%-300% scrollable zoom, 90° pixel rotation,
//! conversation photo carousel (Prev/Next), Copy Image, Save As, and non-blocking async Tesseract OCR.

use cpui::{Bitmap, ClipboardImage, FileDialog, IconName, Ui};
use std::path::{Path, PathBuf};
use zalo_protocol::models::Language;

use crate::theme::bi;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotoCarouselEntry {
    pub msg_id: String,
    pub local_path: Option<PathBuf>,
    pub remote_url: Option<String>,
    pub title: String,
}

/// Deferred async actions emitted by `PhotoViewerState::show` so the UI thread NEVER blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhotoViewerAction {
    RunAsyncOcr(PathBuf),
    FetchRemoteEntry {
        msg_id: String,
        url: String,
        title: String,
    },
}

#[derive(Default)]
pub struct PhotoViewerState {
    pub msg_id: Option<String>,
    pub path: Option<PathBuf>,
    pub title: String,
    pub zoom: f32,
    pub rotation_deg: u16,
    pub raw_rgba: Option<(u32, u32, Vec<u8>)>,
    pub bitmap: Option<Bitmap>,
    pub carousel: Vec<PhotoCarouselEntry>,
    pub carousel_idx: usize,
    pub loading_remote: bool,
    pub pending_fetch: Option<PhotoViewerAction>,
    pub ocr_loading: bool,
    pub ocr_result: String,
    pub ocr_missing_vie: bool,
    pub status: Option<String>,
}

impl PhotoViewerState {
    pub fn open_file_with_carousel(
        &mut self,
        ui: &mut Ui<'_>,
        path: &Path,
        title: String,
        carousel: Vec<PhotoCarouselEntry>,
        lang: Language,
    ) {
        self.open_entry_with_carousel(ui, None, Some(path), None, title, carousel, lang);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_entry_with_carousel(
        &mut self,
        ui: &mut Ui<'_>,
        target_msg_id: Option<&str>,
        fallback_path: Option<&Path>,
        fallback_remote_url: Option<String>,
        title: String,
        carousel: Vec<PhotoCarouselEntry>,
        lang: Language,
    ) {
        self.carousel = if carousel.is_empty() {
            vec![PhotoCarouselEntry {
                msg_id: target_msg_id.unwrap_or_default().to_string(),
                local_path: fallback_path.map(Path::to_path_buf),
                remote_url: fallback_remote_url,
                title: title.clone(),
            }]
        } else {
            carousel
        };

        let idx = target_msg_id
            .filter(|id| !id.is_empty())
            .and_then(|id| self.carousel.iter().position(|e| e.msg_id == id))
            .or_else(|| {
                fallback_path.and_then(|p| {
                    self.carousel
                        .iter()
                        .position(|e| e.local_path.as_deref() == Some(p))
                })
            })
            .unwrap_or(0);

        if let Some(entry) = self.carousel.get_mut(idx) {
            if entry.local_path.is_none() {
                if let Some(p) = fallback_path {
                    entry.local_path = Some(p.to_path_buf());
                }
            }
        }

        self.pending_fetch = self.navigate_to(idx, lang);
        ui.open_dialog("photo_viewer");
    }

    pub fn apply_remote_entry_downloaded(
        &mut self,
        ui: &mut Ui<'_>,
        msg_id: Option<&str>,
        path: &Path,
        title: String,
        carousel: Vec<PhotoCarouselEntry>,
        lang: Language,
    ) {
        if ui.is_dialog_open("photo_viewer") && !self.carousel.is_empty() {
            let mut updated_active = false;
            for (idx, entry) in self.carousel.iter_mut().enumerate() {
                let matches = match msg_id.filter(|m| !m.is_empty()) {
                    Some(mid) => entry.msg_id == mid,
                    None => idx == self.carousel_idx && self.loading_remote,
                };
                if matches {
                    entry.local_path = Some(path.to_path_buf());
                    if idx == self.carousel_idx {
                        updated_active = true;
                    }
                }
            }
            if updated_active {
                let active_title = self
                    .carousel
                    .get(self.carousel_idx)
                    .map(|e| e.title.clone())
                    .filter(|t| !t.is_empty())
                    .unwrap_or(title);
                self.loading_remote = false;
                self.load_current(path, active_title, lang);
            }
        } else {
            self.open_entry_with_carousel(ui, msg_id, Some(path), None, title, carousel, lang);
        }
    }

    pub fn apply_remote_download_failed(&mut self, err: &str, lang: Language) {
        if self.loading_remote {
            self.loading_remote = false;
            self.status = Some(format!(
                "{}: {err}",
                bi(lang, "Không thể tải ảnh", "Failed to load image")
            ));
        }
    }

    pub fn clear_decoded_buffers(&mut self) {
        self.raw_rgba = None;
        self.bitmap = None;
        self.loading_remote = false;
        self.pending_fetch = None;
    }

    pub fn navigate_to(&mut self, idx: usize, lang: Language) -> Option<PhotoViewerAction> {
        let entry = self.carousel.get(idx)?.clone();
        self.carousel_idx = idx;
        self.msg_id = Some(entry.msg_id.clone());
        self.title = entry.title.clone();
        self.zoom = 1.0;
        self.rotation_deg = 0;
        self.ocr_loading = false;
        self.ocr_result.clear();
        self.ocr_missing_vie = false;
        self.status = None;
        self.raw_rgba = None;
        self.bitmap = None;

        if let Some(lp) = entry.local_path {
            self.loading_remote = false;
            self.load_current(&lp, entry.title, lang);
            None
        } else if let Some(url) = entry.remote_url.filter(|u| !u.trim().is_empty()) {
            self.path = None;
            self.loading_remote = true;
            self.status = Some(
                bi(lang, "Đang tải ảnh gốc...", "Loading full image...").to_string(),
            );
            Some(PhotoViewerAction::FetchRemoteEntry {
                msg_id: entry.msg_id,
                url,
                title: entry.title,
            })
        } else {
            self.path = None;
            self.loading_remote = false;
            self.status = Some(
                bi(lang, "Không có nguồn ảnh để hiển thị", "No image source available").to_string(),
            );
            None
        }
    }

    pub fn step_prev(&mut self, lang: Language) -> Option<PhotoViewerAction> {
        if self.carousel_idx == 0 {
            return None;
        }
        self.navigate_to(self.carousel_idx - 1, lang)
    }

    pub fn step_next(&mut self, lang: Language) -> Option<PhotoViewerAction> {
        if self.carousel_idx + 1 >= self.carousel.len() {
            return None;
        }
        self.navigate_to(self.carousel_idx + 1, lang)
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
            zalo_native::zimage::decode_bytes_rgba_bounded(&b, 2560)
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
        let mut action: Option<PhotoViewerAction> = self.pending_fetch.take();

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
                            if let Some(act) = self.step_prev(lang) {
                                action = Some(act);
                            }
                        }
                        if ui
                            .button(bi(lang, "Sau", "Next"))
                            .icon(IconName::ChevronRight)
                            .small()
                            .outline()
                            .disabled(self.carousel_idx + 1 >= self.carousel.len())
                            .clicked()
                        {
                            if let Some(act) = self.step_next(lang) {
                                action = Some(act);
                            }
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
                                .w_fill()
                                .min_w(w)
                                .min_h(h)
                                .center()
                                .children(|ui| {
                                    ui.image(bmp).size(w, h);
                                });
                        });
                } else if self.loading_remote {
                    ui.column()
                        .w_fill()
                        .h(320)
                        .bg_muted()
                        .rounded_md()
                        .center()
                        .gap(10)
                        .children(|ui| {
                            ui.spinner();
                            ui.text(bi(lang, "Đang tải ảnh gốc...", "Loading full image..."))
                                .text_sm()
                                .muted();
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
        if !ui.is_dialog_open("photo_viewer") {
            self.clear_decoded_buffers();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_photo_viewer_carousel_next_to_remote_only_emits_fetch_action() {
        let mut viewer = PhotoViewerState {
            carousel: vec![
                PhotoCarouselEntry {
                    msg_id: "m_local".into(),
                    local_path: Some(PathBuf::from("/tmp/local_0.jpg")),
                    remote_url: Some("https://cdn.zalo.me/0.jpg".into()),
                    title: "local_0.jpg".into(),
                },
                PhotoCarouselEntry {
                    msg_id: "m_remote_1".into(),
                    local_path: None,
                    remote_url: Some("https://cdn.zalo.me/hd_1.jpg".into()),
                    title: "photo_1.jpg".into(),
                },
                PhotoCarouselEntry {
                    msg_id: "m_remote_2".into(),
                    local_path: None,
                    remote_url: Some("https://cdn.zalo.me/hd_2.jpg".into()),
                    title: "photo_2.jpg".into(),
                },
            ],
            carousel_idx: 0,
            msg_id: Some("m_local".into()),
            ..PhotoViewerState::default()
        };

        let act = viewer.step_next(Language::Vietnamese);
        assert_eq!(
            act,
            Some(PhotoViewerAction::FetchRemoteEntry {
                msg_id: "m_remote_1".into(),
                url: "https://cdn.zalo.me/hd_1.jpg".into(),
                title: "photo_1.jpg".into(),
            }),
            "navigating Next onto a remote-only carousel entry must emit FetchRemoteEntry"
        );
        assert!(
            viewer.loading_remote,
            "loading_remote must be true while fetching remote carousel entry"
        );
        assert_eq!(viewer.carousel_idx, 1);
        assert_eq!(viewer.msg_id.as_deref(), Some("m_remote_1"));

        let act2 = viewer.step_next(Language::English);
        assert_eq!(
            act2,
            Some(PhotoViewerAction::FetchRemoteEntry {
                msg_id: "m_remote_2".into(),
                url: "https://cdn.zalo.me/hd_2.jpg".into(),
                title: "photo_2.jpg".into(),
            })
        );
        assert_eq!(viewer.carousel_idx, 2);

        viewer.raw_rgba = Some((2, 2, vec![255u8; 16]));
        viewer.bitmap = Bitmap::from_rgba(2, 2, vec![255u8; 16]);
        viewer.clear_decoded_buffers();
        assert!(viewer.raw_rgba.is_none());
        assert!(viewer.bitmap.is_none());
        assert!(!viewer.loading_remote);
    }
}
