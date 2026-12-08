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

Số liệu dưới đây đo trực tiếp trên cùng một máy (`AMD Ryzen 7 7800X3D`, 16 luồng, 30.94 GiB RAM, kernel `7.3.6-11-omarchy`, tải hệ thống `0.33` đến `1.52`), chạy 7 vòng xen kẽ (`N=7`) cho mỗi phép đo bằng [`scripts/benchmark_vs_electron.py`](scripts/benchmark_vs_electron.py) và [`scripts/benchmark_electron_core.cjs`](scripts/benchmark_electron_core.cjs).

Đối tượng so sánh gồm bản Zalo Electron đang cài trên hệ thống (`/usr/bin/zalo`, gói `zalo-for-linux-bin 1:26.11.10.26.3.r422.e080c70-1`, Electron `22.3.27`, Node `16.17.1`, SQLite `3.54.1`) và bản biên dịch release `target/release/zalo-rust` (`26.11.12`). Cả hai ứng dụng đều khởi chạy bằng lệnh mặc định trong `Xvfb 1280x800` cách ly với hồ sơ ứng dụng mới (`XDG_CONFIG_HOME` và `XDG_DATA_HOME` rỗng) tại cùng màn hình đăng nhập QR, với 0 lỗi kiểm chứng trên toàn bộ 7 vòng.

### 1. Kích thước, khởi động và bộ nhớ Desktop (trung vị và biên độ `N=7`)

| Chỉ số | Zalo Electron (`/usr/bin/zalo`) | Zalo Rust CPUI Linux | Chênh lệch |
|---|---|---|---|
| Dung lượng gói / nhị phân | 149.7 MiB AppImage (445.0 MiB sau mount; bản Windows 26.11.12 giải nén 611.2 MiB) | 21.7 MiB (1 file ELF duy nhất, đóng gói sẵn 12,950 chuỗi i18n và emoji) | Nhỏ hơn 6.9x (20.5x so với cây AppImage giải nén) |
| Mở cửa sổ X11 (`window map`) | 594.3 ms `[538.3..616.2]` (mount sẵn: 564.6 ms) | 74.5 ms `[63.1..90.3]` (Demo: 89.9 ms) | Nhanh hơn 8.0x |
| Vẽ khung hình đầu (`first paint`) | 891.1 ms `[844.4..952.9]` (mount sẵn: 869.4 ms) | 98.9 ms `[87.8..127.2]` (Demo: 113.8 ms; Headless init: 18.8 ms) | Nhanh hơn 9.0x |
| RAM vật lý toàn cây tiến trình (PSS) | 853.2 MiB `[852.1..909.8]` (tổng RSS cộng gộp: 1,661.7 MiB) | 30.6 MiB `[30.4..30.8]` (Demo: 32.2 MiB; Headless: 17.4 MiB; RSS: 40.1 MiB) | Ít hơn 27.9x (-96.4%) |
| Số tiến trình / luồng sau 4 giây | 13 tiến trình / 279 luồng | 1 tiến trình / 22 luồng (Demo: 21 luồng; Headless: 18 luồng) | Ít hơn 13x tiến trình, 12.7x luồng |

### 2. Engine lõi trong cùng runtime Electron 22.3.27 so với Rust (trung vị `N=7`)

| Tác vụ (kiểm chứng đầu ra từng phép tính, 0 lỗi) | Zalo Electron 22.3.27 (native `sqlite3` + JS/Node) | Zalo Rust CPUI Linux | Chênh lệch |
|---|---|---|---|
| Upsert 5,000 tin SQLite (AES-256-CBC + FTS5, cùng SQL) | 2,121.7 ms `[2,083.8..2,194.0]` (2,357 msg/giây) | 1,490.0 ms `[1,473.6..1,515.1]` (3,356 msg/giây) | Nhanh hơn 1.42x |
| Tìm kiếm FTS5 tiếng Việt không dấu (truy vấn đầu) | 1,126.8 µs `[1,092.7..1,239.1]` (ấm 100 vòng: 776.3 µs) | 383.1 µs `[364.0..418.9]` | Nhanh hơn 2.94x |
| 1,000x `ParamsEncryptor` (AES-256-CBC) | 90.62 ms `[90.24..91.05]` (CryptoJS `NFKh` gốc) / 10.45 ms `[9.08..10.65]` (Node OpenSSL) | 0.37 ms `[0.36..0.38]` | Nhanh hơn 247x (28.5x so với OpenSSL) |
| 1,000x WebSocket AES-256-GCM + zlib | 89.76 ms `[85.99..91.83]` (WebCrypto + zlib) / 55.53 ms `[54.17..59.57]` (Node OpenSSL + zlib) | 63.09 ms `[62.01..64.29]` | Nhanh hơn 1.42x WebCrypto; chậm hơn 14% OpenSSL đồng bộ |
| 500x Signal E2EE Double Ratchet | 241.72 ms `[238.84..247.48]` (`libsignal-protocol.static.js` gốc) | 1.27 ms `[1.24..1.31]` | Nhanh hơn 190.4x |

### Phân tích nút cổ chai (limiters) và tái lập

- **Bộ nhớ và khởi động Desktop** Đo RAM vật lý bằng Linux `PSS` (`/proc/<pid>/smaps_rollup`) để tránh cộng trùng trang chia sẻ của Chromium. Ở Electron, 4 tiến trình renderer (~569 MiB PSS), `gpu-process` (~142 MiB PSS) và tiến trình chính (~126 MiB PSS) chiếm phần lớn bộ nhớ; mount FUSE DwarFS chỉ tốn khoảng 22 đến 30 ms (~3% tổng thời gian khởi động). Ở Rust, `CallEngine::new()` gọi đồng bộ `pactl` (~2.3 ms) và `gst-inspect-1.0 webrtcbin` (~5.8 ms khi cache ấm, nhưng có thể tăng lên ~745 ms nếu `XDG_CACHE_HOME` chưa có `gstreamer-1.0/registry.x86_64.bin`).
- **Upsert 5,000 tin SQLite** Cả hai bên đều bị giới hạn ~90% thời gian bởi câu lệnh `DELETE FROM message_fts WHERE msgId = ?` quét tuyến tính $O(N^2)$ trên cột `msgId UNINDEXED` của bảng ảo FTS5 (khi bỏ bước xóa để đo chẩn đoán insert thuần trên Electron, thời gian giảm từ 2,121.7 ms xuống 208.6 ms). Phần chênh 632 ms còn lại đến từ chi phí N-API và hàng đợi luồng libuv trên 35,000 lệnh bất đồng bộ của `node_sqlite3`.
- **WebSocket AES-256-GCM + zlib** Bản Rust nhanh hơn 1.42x so với luồng WebCrypto bất đồng bộ mà Zalo PC sử dụng, nhưng chậm hơn 14% so với Node OpenSSL đồng bộ vì `flate2` đang dùng backend `miniz_oxide` thuần Rust (`Compression::fast()`) thay vì `zlib-motley` SIMD của Chromium (đo tách trong Electron: `zlib` 26.2 ms + `AES-GCM` 25.9 ms).
- **Signal E2EE và `ParamsEncryptor`** Ngay cả khi V8 đã liên kết sạch asm.js của `libsignal-protocol.static.js`, mỗi tin E2EE trong Electron vẫn phải qua lời gọi bất đồng bộ `crypto.webcrypto.subtle` và cấp phát đối tượng ProtoBuf/ByteBuffer, còn Rust thực thi đồng bộ trên stack với AES-NI.

Chạy lại đúng bộ benchmark so sánh trên máy Linux có sẵn `/usr/bin/zalo`:

```bash
cargo build --release
python3 scripts/benchmark_vs_electron.py --trials 7 --out-dir /tmp/zalo-bench-results
```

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
