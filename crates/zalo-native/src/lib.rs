pub mod db_cross;
pub mod mp4thumb;
pub mod os_linux;
pub mod zaudio;
pub mod zcall;
pub mod zemoji_data;
pub mod zfile;
pub mod zimage;
pub mod zjxl;
pub mod zlang;
pub mod zlogger;
pub mod zocr;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::Instant;
    use zalo_protocol::models::{CallKind, CallState, Language};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "zalo_native_test_{}_{}_{}",
                label,
                std::process::id(),
                seq
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create test temp dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_zlang_detection_and_i18n() {
        assert_eq!(zlang::detect_language("Xin chào tiếng Việt có dấu"), "vi");
        assert_eq!(zlang::detect_language("Hello native Rust Linux"), "en");
        let cat = zlang::I18nCatalog::new();
        assert_eq!(cat.t(Language::Vietnamese, "NAV_CHATS"), "Tin nhắn");
        assert_eq!(cat.t(Language::English, "NAV_CHATS"), "Messages");
    }

    #[test]
    fn test_zimage_encode_and_thumbnail() {
        let rgba = vec![0x00, 0x68, 0xFF, 0xFF].repeat(64 * 64);
        let png = zimage::encode_rgba_to_png(64, 64, &rgba).unwrap();
        let (thumb, tw, th) = zimage::generate_thumbnail(&png, 16, 16).unwrap();
        assert_eq!((tw, th), (16, 16));
        assert!(!thumb.is_empty());
    }

    #[test]
    fn test_zfile_compression_and_mime() {
        let orig = b"Zalo Rust Linux high performance compression test!".repeat(20);
        let gz = zfile::gzip_compress(&orig).unwrap();
        assert_eq!(zfile::gzip_decompress(&gz).unwrap(), orig);
        let zs = zfile::zstd_compress(&orig).unwrap();
        assert_eq!(zfile::zstd_decompress(&zs).unwrap(), orig);
        assert_eq!(
            zfile::detect_mime(Path::new("a.png"), b"\x89PNG\r\n\x1a\n1234"),
            "image/png"
        );
        assert!(zfile::is_blocked_extension(Path::new("bad.exe")));
        assert!(!zfile::is_blocked_extension(Path::new("ok.pdf")));
    }

    #[test]
    fn test_linux_sysinfo_and_single_instance() {
        let snap = os_linux::get_system_snapshot();
        assert!(snap.cpu_cores >= 1);
        assert!(snap.process_rss_mb > 0.0);
        let imei = os_linux::generate_linux_imei();
        assert!(imei.ends_with("-linux"));

        let lock_name = format!("zalo-rust-unit-test-{}", std::process::id());
        let g1 = os_linux::SingleInstanceGuard::try_acquire(&lock_name, None).unwrap();
        assert!(g1.is_some());
        let g2 = os_linux::SingleInstanceGuard::try_acquire(&lock_name, Some("zalo://test")).unwrap();
        assert!(g2.is_none());
        let forwarded = g1.as_ref().unwrap().poll_incoming_command();
        assert_eq!(forwarded.as_deref(), Some("zalo://test"));
    }

    #[test]
    fn test_zcall_lifecycle() {
        let mut eng = zcall::CallEngine::new();
        let s = eng.start_outgoing("u1", "Minh", CallKind::Video, vec!["u1".into()]);
        assert_eq!(s.state, CallState::OutgoingRinging);
        eng.accept();
        assert_eq!(eng.active.as_ref().unwrap().state, CallState::Active);
        eng.toggle_mic();
        eng.toggle_screenshare();
        assert!(eng.active.as_ref().unwrap().mic_muted);
        assert!(eng.active.as_ref().unwrap().screen_sharing);
        let ended = eng.end_call().unwrap();
        assert_eq!(ended.state, CallState::Ended);
    }

    #[test]
    fn test_embedded_i18n_catalog_zero_external_path() {
        assert_eq!(zlang::embedded_vi_catalog().len(), 6475);
        assert_eq!(zlang::embedded_en_catalog().len(), 6475);

        let cat = zlang::I18nCatalog::new();
        let (vi_count, en_count) = cat.entry_count();
        assert!(vi_count >= 6475, "expected >=6475 VI strings, got {vi_count}");
        assert!(en_count >= 6475, "expected >=6475 EN strings, got {en_count}");

        assert_eq!(cat.t(Language::Vietnamese, "STR_CALL"), "Gọi điện");
        assert!(!cat.t(Language::English, "STR_CALL").is_empty());
        assert_ne!(cat.t(Language::English, "STR_CALL"), "STR_CALL");
        assert_ne!(cat.t(Language::Vietnamese, "CHAT_BOX_LIST_LOAD_ERROR"), "CHAT_BOX_LIST_LOAD_ERROR");
        assert_ne!(cat.t(Language::English, "CHAT_BOX_LIST_LOAD_ERROR"), "CHAT_BOX_LIST_LOAD_ERROR");

        assert_eq!(cat.t(Language::Vietnamese, "SETTINGS_AUTOSTART"), "Khởi chạy cùng Linux (~/.config/autostart)");
        assert_eq!(cat.t(Language::English, "SETTINGS_AUTOSTART"), "Launch on Linux startup (~/.config/autostart)");
        assert_eq!(cat.t(Language::English, "CALL_INCOMING_VIDEO"), "Incoming video call");
    }

    #[test]
    fn test_zemoji_authentic_datasets_and_expansion() {
        assert_eq!(zemoji_data::emoji_shortcode_count(), 1636);
        assert_eq!(zemoji_data::suggestion_keyword_count(), 3813);
        assert_eq!(zemoji_data::list_slash_shortcodes().len(), 48);
        assert_eq!(zemoji_data::list_all_shortcodes().len(), 1636);

        assert_eq!(zemoji_data::lookup_shortcode("/-heart"), Some("/-heart"));
        assert_eq!(zemoji_data::lookup_shortcode(":copyright:"), Some("©"));

        let expanded = zemoji_data::expand_authentic_shortcodes(
            "Chào /-heart :copyright: :) https://zalo.me 10:30 /-STRONG",
        );
        assert!(expanded.contains("❤️"), "expanded={expanded}");
        assert!(expanded.contains("©"), "expanded={expanded}");
        assert!(expanded.contains("🙂"), "expanded={expanded}");
        assert!(expanded.contains("👍"), "expanded={expanded}");
        assert!(expanded.contains("https://zalo.me"), "must not corrupt URLs: {expanded}");
        assert!(expanded.contains("10:30"), "must not corrupt timestamps: {expanded}");

        let vi_sug = zemoji_data::suggest_emojis_for_keyword("ngọt", 5);
        assert!(!vi_sug.is_empty());
        assert!(vi_sug.iter().any(|e| e == "😋"));
        let en_sug = zemoji_data::suggest_emojis_for_keyword("sweet", 5);
        assert!(!en_sug.is_empty());
        assert!(en_sug.iter().any(|e| e == "😋"));
    }

    #[test]
    fn test_zlang_uppercase_vietnamese_and_multilang_api() {
        assert_eq!(zlang::detect_language("BÁNH MÌ"), "vi");
        assert_eq!(zlang::detect_language("CÀ PHÊ SỮA ĐÁ"), "vi");
        assert_eq!(zlang::detect_language("TIẾNG VIỆT CÓ DẤU"), "vi");

        let all_upper_vi = "ÀÁÃÈÉÌÍÒÓÕÙÚÝĨŨẠẢẤẦẨẪẬẮẰẲẴẶẸẺẼẾỀỂỄỆỈỊỌỎỐỒỔỖỘỚỜỞỠỢỤỦỨỪỬỮỰỲỴỶỸ";
        for ch in all_upper_vi.chars() {
            let s = ch.to_string();
            assert_eq!(
                zlang::detect_language(&s),
                "vi",
                "uppercase Vietnamese char {ch:?} failed detection"
            );
        }

        assert_eq!(zlang::dominant_language("こんにちは世界"), Some("ja"));
        assert_eq!(zlang::dominant_language("你好世界"), Some("zh"));
        assert_eq!(zlang::dominant_language("안녕하세요 반갑습니다"), Some("ko"));
        assert_eq!(zlang::dominant_language("สวัสดีครับ"), Some("th"));
        assert_eq!(zlang::dominant_language("Привет мир"), Some("ru"));
        assert_eq!(zlang::dominant_language("Bonjour, comment allez-vous aujourd'hui?"), Some("fr"));
        assert_eq!(zlang::dominant_language("Guten Tag, wie geht es Ihnen für heute?"), Some("de"));
        assert_eq!(zlang::dominant_language("¡Hola! ¿Cómo estás hoy? Muchas gracias"), Some("es"));
        assert_eq!(zlang::dominant_language("Hello native Rust Linux client"), Some("en"));
        assert_eq!(zlang::dominant_language("12345 !!!"), None);

        let ranked = zlang::detect_languages("Xin chào hello world", 3);
        assert!(!ranked.is_empty());
        assert_eq!(ranked[0].language, "vi");
        assert!(ranked[0].confidence > 0.0 && ranked[0].confidence <= 1.0);

        let info = zlang::zlang_info();
        assert_eq!(info.supported_languages.len(), 10);
        assert!(info.load_error.is_none());
    }

    #[test]
    fn test_zjxl_real_roundtrip_and_mime() {
        assert!(
            zjxl::is_jxl_available(),
            "cjxl and djxl must be available on host"
        );
        let (w, h) = (48u32, 32u32);
        let mut rgba = Vec::with_capacity((w * h * 4) as usize);
        for y in 0..h {
            for x in 0..w {
                rgba.extend_from_slice(&[
                    ((x * 5) % 255) as u8,
                    ((y * 7) % 255) as u8,
                    200u8,
                    if x < 8 { 0u8 } else { 255u8 },
                ]);
            }
        }

        let jxl_bytes = zjxl::encode_rgba_to_jxl(&rgba, w, h, 0.0).expect("encode JXL");
        assert!(zjxl::is_jxl_bytes(&jxl_bytes));
        assert_eq!(zfile::detect_mime(Path::new("photo.jxl"), &jxl_bytes), "image/jxl");
        assert_eq!(zfile::detect_mime(Path::new("photo.jxl"), &[]), "image/jxl");

        let info = zjxl::get_jxl_info(&jxl_bytes).expect("get_jxl_info");
        assert_eq!(info.width, w);
        assert_eq!(info.height, h);
        assert_eq!(info.size_bytes, jxl_bytes.len());

        let decoded = zjxl::decode_jxl_to_rgba(&jxl_bytes).expect("decode_jxl_to_rgba");
        assert_eq!(decoded.width, w);
        assert_eq!(decoded.height, h);
        assert_eq!(decoded.rgba.len(), (w * h * 4) as usize);

        let jpeg = zjxl::decode_jxl_to_jpeg(&jxl_bytes, 85).expect("decode_jxl_to_jpeg");
        assert!(jpeg.starts_with(&[0xFF, 0xD8, 0xFF]));

        let resized_jxl = zjxl::resize_jxl(&jxl_bytes, 24, 24).expect("resize_jxl");
        let resized_info = zjxl::get_jxl_info(&resized_jxl).expect("resized info");
        assert!(resized_info.width <= 24 && resized_info.height <= 24);
        assert_eq!((resized_info.width, resized_info.height), (24, 16));
    }

    #[test]
    fn test_mp4thumb_sub_second_video_and_bounded() {
        assert!(mp4thumb::has_ffmpeg(), "ffmpeg must be available on host");
        let tmp = TestTempDir::new("mp4thumb");
        let video_path = tmp.path().join("short_clip.mp4");
        let thumb_path = tmp.path().join("thumb.png");
        let bounded_path = tmp.path().join("thumb_bounded.png");

        let status = Command::new("ffmpeg")
            .args([
                "-y",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "testsrc=duration=0.4:size=320x180:rate=25",
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
            ])
            .arg(&video_path)
            .status()
            .expect("spawn ffmpeg to generate synthetic <0.5s mp4");
        assert!(status.success(), "synthetic mp4 generation failed");

        let meta = mp4thumb::probe_video(&video_path).expect("probe_video");
        assert_eq!((meta.width, meta.height), (320, 180));
        assert!(meta.duration_secs > 0.0 && meta.duration_secs < 1.0);

        mp4thumb::extract_video_thumbnail(&video_path, &thumb_path, 1.5)
            .expect("extract_video_thumbnail on <0.5s video");
        let thumb_meta = zimage::inspect_image_file(&thumb_path).expect("inspect extracted thumb");
        assert!(thumb_meta.width > 0 && thumb_meta.height > 0);

        mp4thumb::extract_video_thumbnail_bounded(&video_path, &bounded_path, 120, 120, 2.0)
            .expect("extract_video_thumbnail_bounded");
        let bmeta = zimage::inspect_image_file(&bounded_path).expect("inspect bounded thumb");
        assert!(bmeta.width <= 120 && bmeta.height <= 120);
        assert!(bmeta.width > bmeta.height, "aspect ratio must be preserved");
    }

    #[test]
    fn test_zimage_compress_budget_and_white_alpha_flatten() {
        let (w, h) = (256u32, 256u32);
        let mut rgba = Vec::with_capacity((w * h * 4) as usize);
        let mut state: u32 = 0x1234_5678;
        for y in 0..h {
            for x in 0..w {
                if x < 64 && y < 64 {
                    rgba.extend_from_slice(&[0, 0, 0, 0]);
                } else {
                    state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                    let r = (state >> 24) as u8;
                    let g = (state >> 16) as u8;
                    let b = (state >> 8) as u8;
                    rgba.extend_from_slice(&[r, g, b, 255]);
                }
            }
        }
        let png = zimage::encode_rgba_to_png(w, h, &rgba).expect("encode test png");
        assert!(png.len() > 20_000, "test PNG should be large enough to trigger compression");

        let max_bytes = 6_000usize;
        let compressed = zimage::compress_for_upload(&png, max_bytes).expect("compress_for_upload");
        assert!(
            compressed.len() <= max_bytes,
            "compressed {} > max {}",
            compressed.len(),
            max_bytes
        );
        assert!(compressed.starts_with(&[0xFF, 0xD8, 0xFF]));

        let dec = zimage::decode_bytes_rgba(&compressed).expect("decode compressed jpeg");
        let (r0, g0, b0) = (dec.rgba[0], dec.rgba[1], dec.rgba[2]);
        assert!(
            r0 >= 235 && g0 >= 235 && b0 >= 235,
            "expected white background flattening, got RGB({r0},{g0},{b0})"
        );

        let (jpeg_thumb, tw, th) =
            zimage::generate_thumbnail_with_format(&png, 64, 64, image::ImageFormat::Jpeg, 90)
                .expect("generate_thumbnail_with_format");
        assert_eq!((tw, th), (64, 64));
        assert!(jpeg_thumb.starts_with(&[0xFF, 0xD8, 0xFF]));
        let tdec = zimage::decode_bytes_rgba(&jpeg_thumb).expect("decode jpeg thumb");
        assert!(tdec.rgba[0] >= 235 && tdec.rgba[1] >= 235 && tdec.rgba[2] >= 235);
    }

    #[test]
    fn test_zocr_tsv_parsing_pack_check_and_concurrent_bytes() {
        let sample_tsv = "\
level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext
1\t1\t0\t0\t0\t0\t0\t0\t400\t200\t-1\t
5\t1\t1\t1\t1\t1\t10\t20\t50\t18\t95.0\tZalo
5\t1\t1\t1\t1\t2\t70\t20\t60\t18\t91.0\tRust
5\t1\t1\t1\t2\t1\t10\t50\t80\t20\t88.0\tLinux
";
        let parsed = zocr::parse_tesseract_tsv(sample_tsv, "eng", true);
        assert_eq!(parsed.language_used, "eng");
        assert!(parsed.missing_vietnamese_pack);
        assert_eq!(parsed.lines.len(), 2);
        assert_eq!(parsed.lines[0].text, "Zalo Rust");
        assert_eq!(parsed.lines[0].bbox, [10, 20, 120, 18]);
        assert!((parsed.lines[0].confidence - 93.0).abs() < 0.01);
        assert_eq!(parsed.lines[1].text, "Linux");
        assert_eq!(parsed.full_text, "Zalo Rust\nLinux");

        assert!(zocr::is_tesseract_available(), "tesseract must be installed on host");
        let has_vie = zocr::has_vietnamese_pack();
        let langs = zocr::available_ocr_languages();
        assert_eq!(has_vie, langs.iter().any(|l| l == "vie"));

        let rgba = vec![255u8; 64 * 64 * 4];
        let png = zimage::encode_rgba_to_png(64, 64, &rgba).unwrap();
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let bytes = png.clone();
                std::thread::spawn(move || zocr::recognize_image_bytes_structured(&bytes))
            })
            .collect();
        for h in handles {
            let res = h.join().expect("thread ok").expect("structured OCR ok");
            assert_eq!(res.missing_vietnamese_pack, !has_vie);
        }
    }

    #[test]
    fn test_zfile_stat_disk_copy_cancel_and_zwalker_gc() {
        let tmp = TestTempDir::new("zfile_zwalker");
        let src = tmp.path().join("src");
        let sub = src.join("sub");
        let empty_nested = src.join("empty_a").join("empty_b");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(&empty_nested).unwrap();

        let f1 = src.join("keep_marked.txt");
        let f2 = src.join("homeless.tmp");
        let f3 = sub.join("ignored.log");
        let f4 = sub.join("hardlink_a.bin");
        let f5 = sub.join("hardlink_b.bin");
        std::fs::write(&f1, b"hello marked").unwrap();
        std::fs::write(&f2, b"delete me please 12345").unwrap();
        std::fs::write(&f3, b"keep log file").unwrap();
        std::fs::write(&f4, b"shared inode content").unwrap();
        std::fs::hard_link(&f4, &f5).unwrap();

        let st = zfile::file_stat(&f1).unwrap();
        assert!(st.is_file && st.size == 12);
        assert!(zfile::can_read(&f1));
        assert!(zfile::can_write(&f1));
        assert!(zfile::can_read_and_write(&f1));

        let fstats = zfile::stat_folder(&src).unwrap();
        assert_eq!(fstats.file_count, 5);
        assert_eq!(fstats.folder_count, 3);

        let usage = zfile::get_disk_usage(tmp.path()).unwrap();
        assert!(usage.total > 0);
        let mounts = zfile::disk_info().unwrap();
        assert!(!mounts.is_empty());

        let fs_type = zfile::detect_filesystem(tmp.path()).unwrap();
        assert!(!fs_type.is_empty());

        let hl = zfile::detect_hardlinks(&src).unwrap();
        assert_eq!(hl.len(), 1);
        assert_eq!(hl[0].paths.len(), 2);

        assert_eq!(zfile::get_directory_size_by_glob(&src, "*.log"), 13);
        assert_eq!(zfile::get_directory_size_depth(&src, 1), 12 + 22);

        let dest = tmp.path().join("dest");
        let cancel_no = AtomicBool::new(false);
        let copy_res = zfile::copy_folder(&src, &dest, &cancel_no).unwrap();
        assert!(!copy_res.cancelled);
        assert_eq!(copy_res.copied_files, 5);

        let dest_cancelled = tmp.path().join("dest_cancel");
        let cancel_yes = AtomicBool::new(true);
        let cancel_res = zfile::copy_folder(&src, &dest_cancelled, &cancel_yes).unwrap();
        assert!(cancel_res.cancelled);
        assert_eq!(cancel_res.copied_files, 0);

        let walker = zfile::ZWalker::new();
        let scan = walker
            .scan_directory_tracked(&src, &["sub".to_string()])
            .unwrap();
        assert_eq!(scan.file_number, 5);
        assert!(scan.manifest_path.exists());

        let updated = walker
            .update_reference_message_ids(
                &src,
                &[("keep_marked.txt".to_string(), "msg_999".to_string())],
            )
            .unwrap();
        assert_eq!(updated, 1);

        let unmarked = walker
            .stat_unmarked_files(&src, &["*.log".to_string()])
            .unwrap();
        assert_eq!(unmarked.file_number, 3);

        let tracked_refs = HashSet::from(["hardlink_a.bin".to_string(), "hardlink_b.bin".to_string()]);
        let gc = walker
            .delete_homeless_files_with_ignores(&src, &["*.log".to_string()], &tracked_refs)
            .unwrap();
        assert_eq!(gc.deleted_files, 1);
        assert_eq!(gc.freed_bytes, 22);
        assert_eq!(gc.failed_files, 0);
        assert!(f1.exists());
        assert!(!f2.exists());
        assert!(f3.exists());
        assert!(f4.exists());

        let removed_dirs = walker.delete_empty_folders_detailed(&src);
        assert_eq!(removed_dirs.len(), 2);
    }

    #[test]
    fn test_db_cross_roundtrip_and_bin_net() {
        assert_eq!(db_cross::db_cross_version(), "4.0.0-linux-rust");

        let sample = serde_json::json!({
            "msgType": 31,
            "attachs": [{"href": "https://zalo.me/img.jxl", "width": 800, "height": 600}]
        });
        let raw_bin = db_cross::encode_bin_net_json(&sample, db_cross::DbCompression::Zstd).unwrap();
        let parsed = db_cross::parse_bin_net(&raw_bin).unwrap();
        assert_eq!(parsed.result, 0);
        assert_eq!(parsed.encoding, "zstd+json");
        assert_eq!(parsed.attachs.len(), 1);

        let wire = vec![0x08, 42, 0x12, 5, b'h', b'e', b'l', b'l', b'o'];
        let parsed_wire = db_cross::parse_bin_net(&wire).unwrap();
        assert_eq!(parsed_wire.result, 0);
        assert_eq!(parsed_wire.data["field_1"], 42);
        assert_eq!(parsed_wire.data["field_2"], "hello");

        let tmp = TestTempDir::new("db_cross");
        let plain_path = tmp.path().join("plain.sqlite");
        let mut fake_sqlite = b"SQLite format 3\0".to_vec();
        fake_sqlite.extend_from_slice(&b"Zalo PC cross-platform DB row payload! ".repeat(200));
        std::fs::write(&plain_path, &fake_sqlite).unwrap();

        for comp in [
            db_cross::DbCompression::Gzip,
            db_cross::DbCompression::Zlib,
            db_cross::DbCompression::Zstd,
        ] {
            let enc_path = tmp.path().join(format!("backup_{}.zdb", comp.name()));
            let dec_path = tmp.path().join(format!("restored_{}.sqlite", comp.name()));

            db_cross::compress_and_encrypt_db(&plain_path, &enc_path, "ZaloSecret#26", comp)
                .expect("encrypt db");
            let res = db_cross::decompress_and_decrypt_db(&enc_path, &dec_path, "ZaloSecret#26")
                .expect("decrypt db");
            assert_eq!(res.result, 0);
            assert_eq!(res.compression_detected, comp.name());
            assert_eq!(std::fs::read(&dec_path).unwrap(), fake_sqlite);

            let bad_path = tmp.path().join(format!("bad_{}.sqlite", comp.name()));
            assert!(db_cross::decompress_and_decrypt_db(&enc_path, &bad_path, "WrongPass").is_err());
        }
    }

    #[test]
    fn test_zlogger_1mb_rotation_and_15_channels() {
        assert_eq!(zlogger::LogChannel::ALL.len(), 15);
        let tmp = TestTempDir::new("zlogger");
        let logger = zlogger::ZaloFileLogger::new(tmp.path()).expect("init logger");

        for ch in zlogger::LogChannel::ALL {
            logger.info(ch, "channel smoke test").unwrap();
        }
        logger.debug(zlogger::LogChannel::Core, "debug entry").unwrap();
        logger.warn(zlogger::LogChannel::Net, "warn entry").unwrap();
        logger.error(zlogger::LogChannel::E2EE, "error entry").unwrap();

        let chunk = "X".repeat(4000);
        for _ in 0..280 {
            logger.info(zlogger::LogChannel::Storage, &chunk).unwrap();
        }
        assert!(
            logger.rotation_count() >= 1,
            "expected at least 1 rotation after >1 MiB written"
        );
        assert!(logger.log_path().exists());
        assert!(logger.old_log_path().exists());
        let old_sz = std::fs::metadata(logger.old_log_path()).unwrap().len();
        assert!(old_sz > 900_000 && old_sz <= zlogger::DEFAULT_MAX_LOG_BYTES);
    }

    #[test]
    fn test_os_linux_page_size_process_snapshot_autostart_and_clipboard() {
        let ps = os_linux::system_page_size();
        assert!(ps >= 4096 && ps.is_power_of_two());

        let self_pid = std::process::id();
        let snap = os_linux::get_process_snapshot(&[self_pid, 999_999_999]);
        assert_eq!(snap.samples.len(), 1);
        assert_eq!(snap.samples[0].pid, self_pid);
        assert!(snap.samples[0].rss_bytes > 0);
        assert!(snap.samples[0].vsize_bytes > 0);
        assert_eq!(snap.errors.len(), 1);
        assert_eq!(snap.errors[0].pid, 999_999_999);
        assert_eq!(snap.errors[0].code, "ENOENT");

        assert!(!os_linux::get_os_architecture().is_empty());
        assert!(!os_linux::get_os_machine().is_empty());

        let tmp = TestTempDir::new("autostart");
        let fake_bin = Path::new("/usr/local/bin/zalo-rust");
        let enabled_path = os_linux::set_autostart_enabled_in(tmp.path(), fake_bin, true).unwrap();
        assert!(enabled_path.exists());
        let desktop_txt = std::fs::read_to_string(&enabled_path).unwrap();
        assert!(desktop_txt.contains("Exec=/usr/local/bin/zalo-rust %u"));
        let disabled_path = os_linux::set_autostart_enabled_in(tmp.path(), fake_bin, false).unwrap();
        assert!(!disabled_path.exists());

        let started = Instant::now();
        let _res = os_linux::clipboard_copy("zalo-rust-non-hanging-clipboard-test");
        assert!(
            started.elapsed().as_secs_f64() < 3.0,
            "clipboard_copy must never hang"
        );
    }

    #[test]
    fn test_zaudio_chime_devices_and_zcall_incoming_signals() {
        let wav = zaudio::synthesize_notification_chime_wav();
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(&wav[12..16], b"fmt ");
        assert_eq!(&wav[36..40], b"data");
        assert!(wav.len() > 20_000, "240ms @ 44.1kHz 16-bit mono should be ~21KB");
        let non_zero = wav[44..].iter().any(|&b| b != 0);
        assert!(non_zero, "chime PCM waveform must be non-silent");

        let inv = zaudio::list_audio_video_devices();
        assert!(!inv.backend.is_empty());

        let mut eng = zcall::CallEngine::new();
        eng.select_audio_devices(Some("mic_test".into()), Some("spk_test".into()));
        eng.select_camera(Some("/dev/video0".into()));
        assert_eq!(eng.selected_mic.as_deref(), Some("mic_test"));
        assert_eq!(eng.selected_speaker.as_deref(), Some("spk_test"));
        assert_eq!(eng.selected_camera.as_deref(), Some("/dev/video0"));

        let inc = eng.receive_incoming("c42", "u9", "Lan", CallKind::Audio);
        assert_eq!(inc.state, CallState::IncomingRinging);
        assert_eq!(inc.call_id, "c42");

        assert_eq!(
            eng.handle_remote_signal("connecting", &serde_json::json!({})),
            Some(CallState::Connecting)
        );
        assert_eq!(
            eng.handle_remote_signal("accept", &serde_json::json!({})),
            Some(CallState::Active)
        );
        assert_eq!(
            eng.handle_remote_signal("hold", &serde_json::json!({})),
            Some(CallState::OnHold)
        );
        assert_eq!(
            eng.handle_remote_signal("resume", &serde_json::json!({})),
            Some(CallState::Active)
        );
        assert_eq!(
            eng.handle_remote_signal("hangup", &serde_json::json!({})),
            Some(CallState::Ended)
        );
        assert!(eng.active.is_none());

        let offered_state = eng.handle_remote_signal(
            "offer",
            &serde_json::json!({
                "call_id": "c99",
                "conv_id": "u77",
                "peer_name": "Hùng",
                "is_video": true
            }),
        );
        assert_eq!(offered_state, Some(CallState::IncomingRinging));
        assert_eq!(eng.active.as_ref().unwrap().kind, CallKind::Video);

        let modules = zcall::native_module_inventory();
        assert_eq!(modules.len(), 16);
        let names: HashSet<&str> = modules.iter().map(|m| m.zalo_module).collect();
        for expected in [
            "file-utils",
            "file-utilities",
            "zfile",
            "zwalker",
            "zimage",
            "zjxl",
            "mp4thumb",
            "zocr",
            "zlang",
            "zcall",
            "os-sys-info",
            "win-utils",
            "logger",
            "db-cross-v4",
            "sqlite3",
            "v8-profiles",
        ] {
            assert!(names.contains(expected), "missing module {expected} in inventory");
        }
    }
}
