# Zalo PC 26.11.12, bản Rust native cho Linux (CPUI)

[![CI](https://github.com/hieusats/rust-zalo/actions/workflows/ci.yml/badge.svg)](https://github.com/hieusats/rust-zalo/actions/workflows/ci.yml)

Phiên bản viết lại Zalo PC 26.11.12 từ Electron sang Rust native cho Linux, dùng bộ giao diện thuần CPU [CPUI](https://github.com/DEEIX-AI/cpui) (`cpui 0.1.4`, không dùng GPU, vẽ lại theo vùng thay đổi, hỗ trợ Wayland/X11, IBus/Fcitx5 tiếng Việt và XDG File Portal).

## Kiến trúc workspace (7 crates)

- [`crates/zalo-protocol`](crates/zalo-protocol): Giao thức dây mạng Zalo v697 (`apiType=30`), `ParamsEncryptor` (AES-256-CBC `zcid`), `PasswordCipher`, `ZpwSekCipher` (16/24/32 byte), `sign_key` (MD5 `zsecure`), khung nhị phân WebSocket 4 byte LE + AES-GCM (16B IV + 16B AAD) + zlib/gzip và bóc phong bì kép, mã hóa DB Zalo v0/v1 (`NFKh` 38 vòng và WebCrypto) cùng `SecureLocalStorage` (`z_ecrp_`), đủ 35 lệnh WebSocket E2EE/offline và registry 454 endpoint `/api/*`.
- [`crates/zalo-e2ee`](crates/zalo-e2ee): Signal Protocol v3 thuần Rust tương thích hai chiều với `libsignal-protocol.static.js` của Zalo PC 26.11.12. Dùng chuỗi HKDF `"ZaloText"`, `"ZaloRatchet"`, `"ZaloMessageKeys"`, `"ZaloGroup"`, khóa công khai Curve25519 33 byte đầu `0x05`, MAC 66 byte, chữ ký `curve25519_sign`/`curve25519_verify`, Group SenderKey 0x04, `previousCounter`, tối đa 40 phiên cũ `previous_sessions`, JSON `SessionRecord` và Safety Number 60 chữ số khớp `FingerprintGenerator(5200)`. Kiểm chứng hình thức TLA+ tại [E2eeRatchet.tla](.agents/skills/verify-e2ee-ratchet/spec/E2eeRatchet.tla) (924 trạng thái, 6/6 bất biến đạt).
- [`crates/zalo-storage`](crates/zalo-storage): 89 bảng SQLite ở chế độ WAL, chỉ mục phụ, mã hóa trường dữ liệu AES-256-CBC hỗ trợ xoay khóa `rekey_cipher` theo `dkey`, phân trang composite `(localDttm, msgId)`, tìm kiếm FTS5 tiếng Việt chuẩn hóa NFD (`fold_vietnamese`) và bộ xếp hạng đa tín hiệu cho danh bạ, nhóm, tệp và liên kết.
- [`crates/zalo-native`](crates/zalo-native): Thay thế Linux native cho 16 mô-đun trong `native/nativelibs/` và đóng gói sẵn 12,950 chuỗi i18n VI/EN cùng 1,636 mã emoji và 3,813 gợi ý emoji Zalo trong 237 KiB nén gzip (`crates/zalo-native/assets/`, tái tạo bằng `python3 scripts/extract_zalo_assets.py`):
  - `zimage` và `zjxl`: giải mã/mã hóa PNG/JPEG/WebP/JXL (`cjxl`/`djxl`), nén ảnh theo ngân sách byte, chụp ảnh vùng Wayland (`slurp`/`grim`) và X11 (`import`).
  - `mp4thumb`: trích xuất thumbnail và metadata video qua `ffmpeg`/`ffprobe` (xử lý được clip dưới 1 giây).
  - `zocr`: trích xuất văn bản có tọa độ TSV qua `tesseract` (cảnh báo rõ khi máy thiếu gói `tesseract-data-vie`).
  - `zfile`, `file-utilities`, `file-utils`, `zwalker`: `stat`, `statvfs`, sao chép hủy được, `ZWalker` dọn cache theo manifest, MD5/SHA256, MIME (có `image/jxl`), gzip/zstd, `xdg-open`.
  - `zlang`: nhận diện 10 ngôn ngữ có điểm tin cậy và danh mục 12,950 chuỗi VI/EN đóng gói sẵn.
  - `zaudio` và `zcall`: ghi và phát tin nhắn thoại thực qua PipeWire/ALSA, chuông thông báo, liệt kê thiết bị `pactl`/`/dev/video*` và máy trạng thái cuộc gọi.
  - `zlogger`, `db_cross` và `os_linux`: xoay log 1 MiB, đọc/giải mã gói `db-cross-v4`, đo RAM bằng `sysconf(_SC_PAGESIZE)`, thông báo D-Bus, clipboard không treo trên X11/Wayland, khóa single-instance xử lý `zalo://`, cài `.desktop` và autostart.
- [`crates/zalo-net`](crates/zalo-net): `ZaloApiClient` (cookie jar, hỗ trợ `proxy_url`, đầy đủ API P0/P1/P2/E2EE) và `ZaloSocketEngine` (xoay vòng `zpw_ws`, tự kéo hàng đợi offline `qCmds`/`ctrl_qCmds`, `HAS_MSG` 533 sang `GET_MSG` 570, dừng kết nối khi `AuthExpired`, watchdog PING 5 giây, giải mã `501`/`521`/`502`/`522`/`601`/`602`/`610`..`613`/`551`/`552`).
- [`crates/zalo-core`](crates/zalo-core): `ZaloEngine` điều phối trạng thái ứng dụng, đồng bộ không ghi đè metadata, phân phối khóa E2EE `WS 540`/`561`, Cloud of Me, đa tài khoản, đăng xuất sạch, Demo Workspace và bộ benchmark.
- [`src/`](src): Giao diện CPUI 0.1.4 dịch đầy đủ VI/EN gồm màn hình đăng nhập (QR Live, Password V2 + Captcha, Enterprise, Demo), thanh hội thoại (lọc, nháp, menu chuột phải, tìm kiếm FTS5, ẩn bằng PIN, nhãn màu), khu vực chat (soạn nhiều dòng, dán ảnh `Ctrl+V`, `/shortcut`, `@mention`, quote, forward nhiều người, thu hồi, xóa phía tôi, reaction gộp, link preview, poll đóng/thêm chọn/xem người chọn, voice ghi/phát thực, Doodle, Photo Viewer xoay/carousel/OCR bất đồng bộ, Signal E2EE), bảng thông tin hội thoại, Danh bạ/Nhóm/OA/Chặn, Zalo To-Do, Cloud of Me, Cài đặt 9 tab thực thi thật và tab Công cụ & Hiệu năng.

## Hiệu năng đo thực tế trên Linux (Release build)

| Chỉ số | Zalo Electron gốc | Zalo Rust CPUI Linux |
|---|---|---|
| Kích thước gói / binary | ~300+ MB | 22 MB (1 file duy nhất, đã đóng gói 12,950 chuỗi i18n và emoji) |
| RAM (RSS) khi mở GUI X11 | ~550 MB | ~44 MB (Headless: 17.4 MB) |
| Thời gian khởi động lạnh | ~2,500 đến 4,000 ms | ~20 ms |
| Ghi 5,000 tin SQLite (AES-256-CBC + FTS5) | Không đo | ~3,410 msg/giây (~1.47 s) |
| Tìm kiếm FTS5 tiếng Việt không dấu | Không đo | ~376 µs (< 0.4 ms) |
| 1,000x `ParamsEncryptor` (AES-256-CBC) | Không đo | 0.35 ms |
| 1,000x WebSocket AES-GCM + Zlib | Không đo | 61.2 ms |
| 500x Signal E2EE Double Ratchet | Không đo | 1.23 ms |

## Biên dịch và kiểm thử trên Linux

```bash
# Biên dịch bản tối ưu (Release)
cargo build --release

# Chạy toàn bộ 92 unit và integration tests trên 7 crates
cargo test --workspace --release

# Kiểm tra tương thích trực tiếp Node.js và Rust với Zalo PC 26.11.12 (yêu cầu recovered-src)
node scripts/verify_protocol_interop.mjs
node scripts/verify_e2ee_interop.mjs

# Tái tạo tài nguyên i18n và emoji nén gzip từ recovered-src
python3 scripts/extract_zalo_assets.py

# Khởi chạy giao diện CPUI (màn hình đăng nhập QR thật từ wpa.zalo.me)
./target/release/zalo-rust

# Khởi chạy chế độ Demo (Light / Dark) hoặc cửa sổ gọn (780x640)
./target/release/zalo-rust --demo --theme light
./target/release/zalo-rust --demo --theme dark
./target/release/zalo-rust --demo --launch-compact-app

# Tự kiểm thử 7/7 (gồm API thật wpa.zalo.me + QR PNG + WS loopback + E2EE + 89 bảng SQLite)
./target/release/zalo-rust --self-test

# Chạy benchmark hiệu năng JSON (offline)
./target/release/zalo-rust --benchmark

# Chạy nền headless daemon (hỗ trợ mở liên kết zalo://)
./target/release/zalo-rust --headless

# Kết xuất PNG trực tiếp qua CPUI Offscreen (không cần X11/Wayland)
./target/release/zalo-rust --demo --render-offscreen /tmp/zalo.png

# Cài đặt lối tắt vào trình khởi chạy ứng dụng Linux (~/.local/share/applications/zalo-rust.desktop)
./target/release/zalo-rust --install-desktop
```

## CI/CD

Quy trình kiểm thử và phát hành chạy trên `ubuntu-latest` qua ba tệp cấu hình sau:

- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) chạy ba job song song khi có push vào `master`, pull request, chạy thủ công hoặc gọi qua `workflow_call`.
  - `check-and-lint` kiểm tra cú pháp shell (`bash -n`, `shellcheck`), chạy `cargo check --workspace --all-targets --locked` với `RUSTFLAGS="-D warnings"` và chạy `cargo clippy` chặn lỗi `clippy::correctness` cùng `clippy::suspicious`.
  - `formal-e2ee-tla` xác minh mô hình Signal E2EE bằng TLC (`tla2tools.jar` v1.7.4 đã ghim SHA-256).
  - `test-xvfb-and-package` chạy 92 bài kiểm thử release, chạy kiểm thử CLI và Xvfb GUI kèm kiểm tra SQLite, rồi đóng gói thử nghiệm `.tar.gz` và `.deb`.
- [`.github/workflows/release.yml`](.github/workflows/release.yml) gọi `ci.yml`, xác minh lại `SHA256SUMS.txt` và tải gói lên GitHub Release theo cơ chế lũy đẳng khi có thẻ `v*.*.*` hoặc khi chạy `workflow_dispatch` với `dry_run=false`.
- [`.github/dependabot.yml`](.github/dependabot.yml) kiểm tra bản cập nhật hàng tuần cho Cargo và GitHub Actions.

Chạy cục bộ đúng các kịch bản mà CI thực thi:

```bash
# Kiểm chứng hình thức TLA+ cho Signal E2EE
./scripts/ci/check-tla.sh

# Kiểm thử CLI và 4 luồng giao diện CPUI trong Xvfb cách ly
./scripts/ci/verify-xvfb.sh

# Đóng gói bản phân phối Linux (.tar.gz, .deb nếu có dpkg-deb, SHA256SUMS.txt)
./scripts/ci/package-linux.sh --dist dist
```

Để tạo bản phát hành mới trên GitHub Releases, gắn thẻ phiên bản và đẩy thẻ lên kho nguồn:

```bash
git tag v26.11.12
git push origin v26.11.12
```
