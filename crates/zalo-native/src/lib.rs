pub mod mp4thumb;
pub mod os_linux;
pub mod zcall;
pub mod zfile;
pub mod zimage;
pub mod zlang;
pub mod zocr;

#[cfg(test)]
mod tests {
    use super::*;
    use zalo_protocol::models::Language;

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
            zfile::detect_mime(std::path::Path::new("a.png"), b"\x89PNG\r\n\x1a\n1234"),
            "image/png"
        );
        assert!(zfile::is_blocked_extension(std::path::Path::new("bad.exe")));
        assert!(!zfile::is_blocked_extension(std::path::Path::new("ok.pdf")));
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
        let s = eng.start_outgoing("u1", "Minh", zalo_protocol::models::CallKind::Video, vec!["u1".into()]);
        assert_eq!(s.state, zalo_protocol::models::CallState::OutgoingRinging);
        eng.accept();
        assert_eq!(eng.active.as_ref().unwrap().state, zalo_protocol::models::CallState::Active);
        eng.toggle_mic();
        eng.toggle_screenshare();
        assert!(eng.active.as_ref().unwrap().mic_muted);
        assert!(eng.active.as_ref().unwrap().screen_sharing);
        let ended = eng.end_call().unwrap();
        assert_eq!(ended.state, zalo_protocol::models::CallState::Ended);
    }
}
