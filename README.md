# Zalo PC 26.11.12 — Rust Native Edition for Linux (CPUI)

Phiên bản viết lại toàn bộ Zalo PC 26.11.12 từ Electron/Chromium sang **Rust 100% native cho Linux**, sử dụng bộ giao diện thuần CPU **[CPUI](https://github.com/DEEIX-AI/cpui)** (`cpui 0.1.4`, Zero-GPU, damage-region redraw, HarfRust/Skrifa/Tiny-Skia, hỗ trợ Wayland/X11, IBus/Fcitx5 gõ tiếng Việt, XDG File Portal).

## Kiến trúc Workspace (7 crates)

- [`crates/zalo-protocol`](crates/zalo-protocol): Giao thức dây mạng Zalo v697 (`apiType=30`), bộ mật mã `ParamsEncryptor` (AES-256-CBC `zcid`), `PasswordCipher`, `ZpwSekCipher`, `sign_key` (MD5 `zsecure`), khung nhị phân WebSocket 4-byte LE + AES-GCM (16B IV + 16B AAD) + zlib, `LocalFieldCipher` (`v1:` AES-256-CBC), cùng registry toàn bộ **454 `/api/*` endpoints**.
- [`crates/zalo-e2ee`](crates/zalo-e2ee): **Signal Protocol v3** thuần Rust — X25519 X3DH, Double Ratchet (hỗ trợ tin nhắn đến sai thứ tự), AES-256-CBC + HMAC-SHA256, Group Sender Keys (ký Ed25519), **Safety Number 60 chữ số** (SHA-512 5200 vòng), và schema Protobuf `MessageProtocol.proto`.
- [`crates/zalo-storage`](crates/zalo-storage): **89 bảng SQLite** đầy đủ theo schema gốc Zalo PC, WAL mode + 64MB mmap + 32MB page cache, mã hóa trường dữ liệu AES-256-CBC và chỉ mục **FTS5 tìm kiếm tiếng Việt không dấu** (`fold_vietnamese`).
- [`crates/zalo-native`](crates/zalo-native): Thay thế thuần Linux/Rust cho toàn bộ 18 Windows `.node` native addons:
  - `zimage` / `zjxl`: `image` Lanczos3, PNG/JPEG/WebP, chụp màn hình Wayland (`grim`) / X11 (`import`)
  - `mp4thumb`: trích xuất thumbnail & metadata qua `ffmpeg` / `ffprobe`
  - `zocr`: trích xuất văn bản ảnh tiếng Việt/Anh qua `tesseract`
  - `zfile` / `zwalker`: `walkdir`, MD5/SHA256, MIME, gzip/zstd, `xdg-open`
  - `zlang`: nhận diện ngôn ngữ & nạp **12,950 chuỗi i18n VI/EN** từ Zalo 26.11.12
  - `zcall`: máy trạng thái gọi thoại/video VoIP & kiểm tra PipeWire/PulseAudio/GStreamer
  - `os_linux`: đo RAM/CPU từ `/proc`, thông báo D-Bus (`notify-rust`), clipboard (`arboard` / `wl-copy` / `xclip`), khóa single-instance Unix socket, cài `.desktop` & autostart.
- [`crates/zalo-net`](crates/zalo-net): `ZaloApiClient` (cookie jar bền vững, gọi trực tiếp `wpa.zalo.me` `getServerInfo`, `reqqr`, `login_password_v2`, gửi tin/ảnh/tệp/poll/todo/call) và `ZaloSocketEngine` (WebSocket thời gian thực xoay vòng `zpw_ws`, heartbeat `PING`/`PONG`, giải mã AES-GCM+zlib, kèm TCP loopback server kiểm thử).
- [`crates/zalo-core`](crates/zalo-core): `ZaloEngine` điều phối trạng thái ứng dụng, đồng bộ live sync, Demo Workspace đầy đủ tính năng và bộ benchmark tự động.
- [`src/`](src): Giao diện desktop **CPUI 0.1.4** gồm Màn hình Đăng nhập (QR Live + Password V2 + Captcha + Enterprise + Demo), Zalo Blue Rail, Thanh hội thoại (tìm kiếm FTS5 tiếng Việt, bộ lọc, nhãn màu, menu chuột phải), Khu vực Chat (text, quote, ảnh + Photo Viewer + OCR, tệp, voice Opus, link preview, poll bình chọn, sticker, emoji, Doodle vẽ tay, tin nhắn nhanh `/shortcut`, Signal E2EE), Bảng thông tin hội thoại, Danh bạ & Nhóm, Zalo To-Do, Cài đặt 9 tab, và Bảng hiệu năng & công cụ Native.

## Hiệu năng đo thực tế trên Linux (Release Build)

| Chỉ số | Zalo Electron gốc | **Zalo Rust CPUI Linux** |
|---|---|---|
| Kích thước gói / binary | ~300+ MB | **19 MB** (1 file duy nhất) |
| RAM (RSS) khi mở GUI X11 | ~550 MB | **33 – 38 MB** (Headless: **14.5 MB**) |
| Thời gian khởi động lạnh | ~2,500 – 4,000 ms | **~13 – 16 ms** |
| Ghi 5,000 tin SQLite (AES-256-CBC + FTS5) | — | **~4,140 msg/giây** (~1.21 s) |
| Tìm kiếm FTS5 tiếng Việt không dấu | — | **~348 µs** (< 0.4 ms) |
| 1,000x `ParamsEncryptor` (AES-256-CBC) | — | **0.35 ms** |
| 1,000x WebSocket AES-GCM + Zlib | — | **60.3 ms** |
| 500x Signal E2EE Double Ratchet | — | **1.15 ms** |

## Biên dịch & Khởi chạy trên Linux

```bash
# Biên dịch bản tối ưu (Release)
cargo build --release

# Chạy toàn bộ unit tests (20/20)
cargo test --workspace --release

# Khởi chạy ứng dụng GUI CPUI (màn hình đăng nhập QR thật từ wpa.zalo.me)
./target/release/zalo-rust

# Khởi chạy ngay giao diện đầy đủ chế độ Demo (Light / Dark)
./target/release/zalo-rust --demo --theme light
./target/release/zalo-rust --demo --theme dark

# Chế độ cửa sổ gọn (Compact 800x680)
./target/release/zalo-rust --demo --launch-compact-app

# Tự kiểm thử toàn diện 7/7 (gồm API thật wpa.zalo.me + QR PNG + WS loopback + E2EE + 89 bảng SQLite)
./target/release/zalo-rust --self-test

# Chạy bộ Benchmark hiệu năng JSON
./target/release/zalo-rust --benchmark

# Chạy nền Headless daemon không cần màn hình
./target/release/zalo-rust --headless

# Kết xuất PNG trực tiếp qua bộ CPUI Offscreen (không cần X11/Wayland)
./target/release/zalo-rust --demo --render-offscreen /tmp/zalo.png

# Cài đặt lối tắt vào trình khởi chạy ứng dụng Linux (~/.local/share/applications/zalo-rust.desktop)
./target/release/zalo-rust --install-desktop
```
