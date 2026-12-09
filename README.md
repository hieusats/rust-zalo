# rust-zalo (Unofficial Native Linux Client for Zalo PC 26.11.12)

[![CI](https://github.com/hieusats/rust-zalo/actions/workflows/ci.yml/badge.svg)](https://github.com/hieusats/rust-zalo/actions/workflows/ci.yml)
[![Platform: Linux](https://img.shields.io/badge/platform-Linux%20x86__64-blue.svg)](#yêu-cầu-hệ-thống-và-cài-đặt)
[![Rust](https://img.shields.io/badge/built%20with-Rust%20%2B%20CPUI-orange.svg)](#kiến-trúc-workspace-7-crates)
[![Security Policy](https://img.shields.io/badge/security-SECURITY.md-green.svg)](SECURITY.md)

> [!WARNING]
> **Tuyên bố miễn trừ trách nhiệm pháp lý (Legal Disclaimer)**
> Đây là **dự án mã nguồn mở độc lập, không chính thức** phục vụ mục đích nghiên cứu kỹ thuật và khả năng tương tác trên Linux. Dự án **không liên kết, không được ủy quyền hay bảo trợ bởi VNG Corporation hoặc Zalo**. Mọi nhãn hiệu liên quan đến "Zalo" thuộc sở hữu của VNG Corporation. Phần mềm được cung cấp **"NGUYÊN TRẠNG" ("AS IS")** không kèm bảo đảm; người dùng tự chịu toàn bộ rủi ro về tài khoản, dữ liệu và tuân thủ Điều khoản sử dụng. Đọc toàn văn tại [DISCLAIMER.md](DISCLAIMER.md) và các giới hạn bảo mật tại [SECURITY.md](SECURITY.md) trước khi sử dụng.

Ứng dụng khách Linux thuần Rust viết lại từ giao thức Zalo PC `26.11.12` (thay thế Electron), sử dụng bộ giao diện thuần CPU [CPUI](https://github.com/DEEIX-AI/cpui) (`cpui 0.1.4`, không dùng GPU, vẽ lại theo vùng thay đổi, hỗ trợ Wayland/X11, bộ gõ tiếng Việt IBus/Fcitx5 và XDG File Portal).

## Mục lục

- [Tính năng và giới hạn hiện tại](#tính-năng-và-giới-hạn-hiện-tại)
- [Yêu cầu hệ thống và cài đặt](#yêu-cầu-hệ-thống-và-cài-đặt)
- [Hướng dẫn sử dụng nhanh](#hướng-dẫn-sử-dụng-nhanh)
- [Kiến trúc workspace (7 crates)](#kiến-trúc-workspace-7-crates)
- [Bảo mật và quyền riêng tư](#bảo-mật-và-quyền-riêng-tư)
- [Hiệu năng đo thực tế trên Linux](#hiệu-năng-đo-thực-tế-trên-linux)
- [Kiểm thử và xác minh](#kiểm-thử-và-xác-minh)
- [CI/CD và phát hành](#cicd-và-phát-hành)
- [Tuyên bố miễn trừ trách nhiệm pháp lý](#tuyên-bố-miễn-trừ-trách-nhiệm-pháp-lý)

## Tính năng và giới hạn hiện tại

### Đã triển khai

- **Đăng nhập và đa tài khoản**: QR Live từ `wpa.zalo.me`, Password V2 kèm Captcha, Zalo Enterprise, chế độ `--demo` ngoại tuyến và chuyển đổi tài khoản cách ly dữ liệu.
- **Nhắn tin và đồng bộ thời gian thực**: Gửi/nhận tin văn bản, trả lời trích dẫn, `@mention`, chuyển tiếp nhiều hội thoại, thu hồi, xóa phía tôi, reaction gộp, link preview, bình chọn, gửi ảnh/tệp/ghi âm thoại, Doodle, Photo Viewer (xoay, carousel, OCR tiếng Việt bất đồng bộ), tự động kéo hàng đợi ngoại tuyến WebSocket và nút **Đồng bộ** chủ động kèm trạng thái tiến trình.
- **Danh bạ, nhóm và sắp xếp tiếng Việt**: Lọc và tìm kiếm bạn bè/nhóm/OA/chặn/lời mời (chuẩn hóa số điện thoại `+84`/`0`), nạp hồ sơ nhóm và thành viên theo lô, sắp xếp chuẩn chữ cái tiếng Việt (`a < ă < â < ... < d < đ < ... < y`), ảnh đại diện bo tròn trên luồng nền có cache đĩa nguyên tử và ảnh ghép nhóm 2x2 từ 4 thành viên.
- **Mã hóa đầu cuối Signal E2EE**: Hỗ trợ X3DH, Double Ratchet 1:1, Group SenderKey `0x04` và mã an toàn 60 chữ số tương thích dây mạng Zalo PC `26.11.12`.
- **Tiện ích đi kèm**: Cloud of Me, Zalo To-Do, Cài đặt 9 tab, giao diện Sáng/Tối, song ngữ Việt/Anh, chế độ nền `--headless`, liên kết `zalo://` và lối tắt `.desktop`.

### Giới hạn đã biết

- **Cuộc gọi âm thanh/video WebRTC**: Hiện mới hỗ trợ kiểm tra thiết bị PipeWire/PulseAudio/V4L2, tín hiệu và máy trạng thái cuộc gọi; luồng media gọi thoại/video WebRTC đầy đủ vẫn đang hoàn thiện.
- **Lịch sử tin 1:1 cũ**: Máy chủ Zalo chỉ cho phép kéo lịch sử cloud (`/api/cm/*`) cho Nhóm và Cloud of Me; lịch sử 1:1 phụ thuộc vào hàng đợi WebSocket, `get-last-msgs` và tính năng đồng bộ từ điện thoại.
- **Thay đổi giao thức từ phía máy chủ**: Vì là ứng dụng khách không chính thức, các thay đổi API hoặc cơ chế chống gian lận từ phía máy chủ có thể làm gián đoạn tính năng bất cứ lúc nào.

## Yêu cầu hệ thống và cài đặt

### Cách 1: Tải gói dựng sẵn từ GitHub Releases

Tải bản phát hành mới nhất tại [GitHub Releases](https://github.com/hieusats/rust-zalo/releases) và đối chiếu mã băm trước khi cài:

```bash
sha256sum -c SHA256SUMS.txt
```

- **Ubuntu / Debian (`.deb`)**:
  ```bash
  sudo apt install ./zalo-rust_<version>_amd64.deb
  ```
- **Arch Linux, Fedora và các bản phân phối Linux khác (`.tar.gz`)**:
  ```bash
  tar -xzf zalo-rust-<version>-linux-x86_64.tar.gz
  cd zalo-rust-<version>-linux-x86_64
  ./install.sh
  ```

### Cách 2: Biên dịch từ mã nguồn

Cài đặt Rust (`rustup` bản `stable`) và các thư viện hệ thống cần thiết:

- **Ubuntu / Debian**:
  ```bash
  sudo apt-get update
  sudo apt-get install -y pkg-config libfontconfig1-dev libxkbcommon-dev libxkbcommon-x11-0 \
    libwayland-dev libx11-dev libx11-xcb1 libxcb1-dev libxcursor1 libxi6
  # Gói tùy chọn cho thumbnail video, OCR tiếng Việt và ảnh JPEG XL:
  sudo apt-get install -y ffmpeg tesseract-ocr tesseract-ocr-vie libjxl-tools
  ```
- **Arch Linux / Omarchy**:
  ```bash
  sudo pacman -S --needed pkgconf fontconfig libxkbcommon libxkbcommon-x11 wayland libx11 libxcb libxcursor libxi
  # Gói tùy chọn:
  sudo pacman -S --needed ffmpeg tesseract tesseract-data-vie libjxl
  ```

Biên dịch bản tối ưu (Release):

```bash
git clone https://github.com/hieusats/rust-zalo.git
cd rust-zalo
cargo build --release --locked
```

Nhị phân đầu ra nằm tại `./target/release/zalo-rust`.

## Hướng dẫn sử dụng nhanh

```bash
# Khởi chạy giao diện CPUI (màn hình đăng nhập QR thật từ wpa.zalo.me)
./target/release/zalo-rust

# Khởi chạy chế độ Demo ngoại tuyến (Light / Dark) hoặc cửa sổ gọn (780x640)
./target/release/zalo-rust --demo --theme light
./target/release/zalo-rust --demo --theme dark
./target/release/zalo-rust --demo --launch-compact-app

# Dùng thư mục dữ liệu riêng biệt
./target/release/zalo-rust --data-dir /path/to/profile

# Chạy nền headless daemon (hỗ trợ mở liên kết zalo://)
./target/release/zalo-rust --headless

# Kết xuất PNG trực tiếp qua CPUI Offscreen (không cần X11/Wayland)
./target/release/zalo-rust --demo --render-offscreen /tmp/zalo.png

# Cài đặt lối tắt vào menu ứng dụng Linux (~/.local/share/applications/zalo-rust.desktop)
./target/release/zalo-rust --install-desktop

# Tự kiểm thử 7/7 (gồm API thật wpa.zalo.me + QR PNG + WS loopback + E2EE + 89 bảng SQLite)
./target/release/zalo-rust --self-test

# Chạy benchmark hiệu năng JSON ngoại tuyến
./target/release/zalo-rust --benchmark
```

## Kiến trúc workspace (7 crates)

- [`crates/zalo-protocol`](crates/zalo-protocol): Giao thức dây mạng Zalo `v697` (`apiType=30`), `ParamsEncryptor` (AES-256-CBC `zcid`), `PasswordCipher`, `ZpwSekCipher` (16/24/32 byte), `sign_key` (MD5 `zsecure`), khung nhị phân WebSocket 4 byte LE + AES-GCM (16B IV + 16B AAD) + zlib/gzip và bóc phong bì kép, mã hóa DB Zalo v0/v1 (`NFKh` 38 vòng và WebCrypto), `SecureLocalStorage` (`z_ecrp_`), 35 lệnh WebSocket E2EE/offline và danh mục 454 endpoint `/api/*`.
- [`crates/zalo-e2ee`](crates/zalo-e2ee): Signal Protocol v3 thuần Rust tương thích hai chiều với `libsignal-protocol.static.js` của Zalo PC `26.11.12` (HKDF `"ZaloText"`, `"ZaloRatchet"`, `"ZaloMessageKeys"`, `"ZaloGroup"`, khóa Curve25519 33 byte đầu `0x05`, MAC 66 byte, `curve25519_sign`/`verify`, Group SenderKey `0x04`, `previousCounter`, tối đa 40 phiên cũ `previous_sessions`, JSON `SessionRecord` và Safety Number 60 chữ số khớp `FingerprintGenerator(5200)`). Mô hình hình thức TLA+ tại [E2eeRatchet.tla](.agents/skills/verify-e2ee-ratchet/spec/E2eeRatchet.tla) (924 trạng thái, 6/6 bất biến).
- [`crates/zalo-storage`](crates/zalo-storage): 89 bảng SQLite ở chế độ WAL, chỉ mục phụ, mã hóa trường dữ liệu AES-256-CBC hỗ trợ xoay khóa `rekey_cipher` theo `dkey`, phân trang composite `(localDttm, msgId)`, tìm kiếm FTS5 tiếng Việt chuẩn hóa NFD (`fold_vietnamese`), khóa đối chiếu chữ cái tiếng Việt (`vietnamese_sort_key`) và bộ xếp hạng đa tín hiệu.
- [`crates/zalo-native`](crates/zalo-native): Thay thế Linux native cho 16 mô-đun trong `native/nativelibs/` (`zimage`, `zjxl`, `mp4thumb`, `zocr`, `zfile`, `file-utilities`, `file-utils`, `zwalker`, `zlang`, `zaudio`, `zcall`, `zlogger`, `db_cross`, `os_linux`) cùng dữ liệu bản địa hóa VI/EN và emoji nén gzip trong [`crates/zalo-native/assets/`](crates/zalo-native/assets/).
- [`crates/zalo-net`](crates/zalo-net): `ZaloApiClient` (tách riêng `http_cdn` không cookie cho CDN ảnh/media, failover tối đa 4 host kèm tăng `nretry` cho cả GET/POST, kiểm tra giải mã chặt chẽ, hỗ trợ `proxy_url`) và `ZaloSocketEngine` (làm mới `zpw_ws` từ `getServerInfo`, tự kéo `qCmds`/`ctrl_qCmds`, `HAS_MSG` 533 sang `GET_MSG` 570, dừng khi `AuthExpired`, watchdog PING 5 giây).
- [`crates/zalo-core`](crates/zalo-core): `ZaloEngine` điều phối đồng bộ không ghi đè metadata, dọn nhóm đã rời và danh bạ không hợp lệ, tự tạo tên cho nhóm chưa đặt tên, phân phối khóa E2EE `WS 540`/`561`, Cloud of Me, đa tài khoản, đăng xuất sạch, Demo Workspace và bộ benchmark.
- [`src/`](src): Giao diện CPUI `0.1.4` song ngữ VI/EN với cache ảnh đại diện tách biệt (`4,096` mục), cắt tròn khử răng cưa `96x96`, ảnh ghép nhóm 2x2, cache đĩa nguyên tử, backoff lỗi tải ảnh, đồng bộ song song có hiển thị trạng thái trung thực và chẩn đoán lỗi gửi tin trực tiếp trên bong bóng chat.

## Bảo mật và quyền riêng tư

Xem chi tiết mô hình bảo mật, quy trình báo cáo lỗ hổng riêng tư và các giới hạn tại **[SECURITY.md](SECURITY.md)**.

- **Quyền riêng tư mạng**: Kết nối trực tiếp máy chủ Zalo qua TLS (`rustls`), không chứa SDK theo dõi hay telemetry bên thứ ba, tách riêng luồng tải ảnh CDN (`http_cdn`) khỏi cookie phiên.
- **Lưu trữ và giới hạn cục bộ cần lưu ý**:
  - `message` và `async-store` dùng AES-256-CBC (xoay khóa sang `dkey`), nhưng khóa gốc giải mã phiên đăng nhập hiện suy dẫn từ định danh máy cục bộ (chưa dùng OS Keyring/TPM).
  - Bảng `message_fts` (tìm kiếm toàn văn), thư mục `media/`, `cache/avatars/` và `logs/log.log` được lưu không mã hóa trên đĩa.
  - Khuyến nghị bật mã hóa toàn ổ đĩa (LUKS) và siết quyền thư mục dữ liệu sau khi chạy:
    ```bash
    chmod 700 ~/.local/share/zalo-rust && chmod 600 ~/.local/share/zalo-rust/*.db
    ```
- **Signal E2EE**: Bản cài đặt độc lập đã qua kiểm chứng mô hình TLA+ và kiểm thử tương thích, nhưng **chưa qua kiểm toán mật mã độc lập**. Hãy luôn đối chiếu Safety Number 60 chữ số qua kênh ngoài cho nội dung quan trọng.
- **Báo cáo lỗ hổng**: Không mở Issue công khai cho lỗi bảo mật; hãy gửi qua [GitHub Private Vulnerability Reporting](https://github.com/hieusats/rust-zalo/security/advisories/new).

## Hiệu năng đo thực tế trên Linux

Số liệu dưới đây đo trực tiếp trên cùng một máy (`AMD Ryzen 7 7800X3D`, 16 luồng, 30.94 GiB RAM, kernel `7.3.6-11-omarchy`, tải hệ thống `0.33` đến `1.52`), chạy 7 vòng xen kẽ (`N=7`) cho mỗi phép đo bằng [`scripts/benchmark_vs_electron.py`](scripts/benchmark_vs_electron.py) và [`scripts/benchmark_electron_core.cjs`](scripts/benchmark_electron_core.cjs).

Đối tượng so sánh gồm bản Zalo Electron đang cài trên hệ thống (`/usr/bin/zalo`, gói `zalo-for-linux-bin 1:26.11.10.26.3.r422.e080c70-1`, Electron `22.3.27`, Node `16.17.1`, SQLite `3.54.1`) và bản biên dịch release `target/release/zalo-rust` (`26.11.12`). Cả hai ứng dụng đều khởi chạy bằng lệnh mặc định trong `Xvfb 1280x800` cách ly với hồ sơ ứng dụng mới (`XDG_CONFIG_HOME` và `XDG_DATA_HOME` rỗng) tại cùng màn hình đăng nhập QR, với 0 lỗi kiểm chứng trên toàn bộ 7 vòng.

### 1. Kích thước, khởi động và bộ nhớ Desktop (trung vị và biên độ `N=7`)

| Chỉ số | Zalo Electron (`/usr/bin/zalo`) | Zalo Rust CPUI Linux | Chênh lệch |
|---|---|---|---|
| Dung lượng gói / nhị phân | 149.7 MiB AppImage (445.0 MiB sau mount; bản Windows 26.11.12 giải nén 611.2 MiB) | 21.7 MiB (1 file ELF duy nhất, đóng gói sẵn 12,950 chuỗi i18n và emoji) | Nhỏ hơn 6.9x (20.5x so với cây AppImage giải nén) |
| Mở cửa sổ X11 (`window map`) | 594.3 ms `[538.3..616.2]` (mount sẵn 564.6 ms) | 74.5 ms `[63.1..90.3]` (Demo 89.9 ms) | Nhanh hơn 8.0x |
| Vẽ khung hình đầu (`first paint`) | 891.1 ms `[844.4..952.9]` (mount sẵn 869.4 ms) | 98.9 ms `[87.8..127.2]` (Demo 113.8 ms; Headless init 18.8 ms) | Nhanh hơn 9.0x |
| RAM vật lý toàn cây tiến trình (PSS) | 853.2 MiB `[852.1..909.8]` (tổng RSS cộng gộp 1,661.7 MiB) | 30.6 MiB `[30.4..30.8]` (Demo 32.2 MiB; Headless 17.4 MiB; RSS 40.1 MiB) | Ít hơn 27.9x (-96.4%) |
| Số tiến trình / luồng sau 4 giây | 13 tiến trình / 279 luồng | 1 tiến trình / 22 luồng (Demo 21 luồng; Headless 18 luồng) | Ít hơn 13x tiến trình, 12.7x luồng |

### 2. Engine lõi trong cùng runtime Electron 22.3.27 so với Rust (trung vị `N=7`)

| Tác vụ (kiểm chứng đầu ra từng phép tính, 0 lỗi) | Zalo Electron 22.3.27 (native `sqlite3` + JS/Node) | Zalo Rust CPUI Linux | Chênh lệch |
|---|---|---|---|
| Upsert 5,000 tin SQLite (AES-256-CBC + FTS5, cùng SQL) | 2,121.7 ms `[2,083.8..2,194.0]` (2,357 msg/giây) | 1,490.0 ms `[1,473.6..1,515.1]` (3,356 msg/giây) | Nhanh hơn 1.42x |
| Tìm kiếm FTS5 tiếng Việt không dấu (truy vấn đầu) | 1,126.8 µs `[1,092.7..1,239.1]` (ấm 100 vòng 776.3 µs) | 383.1 µs `[364.0..418.9]` | Nhanh hơn 2.94x |
| 1,000x `ParamsEncryptor` (AES-256-CBC) | 90.62 ms `[90.24..91.05]` (CryptoJS `NFKh` gốc) / 10.45 ms `[9.08..10.65]` (Node OpenSSL) | 0.37 ms `[0.36..0.38]` | Nhanh hơn 247x (28.5x so với OpenSSL) |
| 1,000x WebSocket AES-256-GCM + zlib | 89.76 ms `[85.99..91.83]` (WebCrypto + zlib) / 55.53 ms `[54.17..59.57]` (Node OpenSSL + zlib) | 63.09 ms `[62.01..64.29]` | Nhanh hơn 1.42x WebCrypto; chậm hơn 14% OpenSSL đồng bộ |
| 500x Signal E2EE Double Ratchet | 241.72 ms `[238.84..247.48]` (`libsignal-protocol.static.js` gốc) | 1.27 ms `[1.24..1.31]` | Nhanh hơn 190.4x |

### Phân tích nút cổ chai (limiters) và tái lập

- **Bộ nhớ và khởi động Desktop**: Đo RAM vật lý bằng Linux `PSS` (`/proc/<pid>/smaps_rollup`) để tránh cộng trùng trang chia sẻ của Chromium. Ở Electron, 4 tiến trình renderer (~569 MiB PSS), `gpu-process` (~142 MiB PSS) và tiến trình chính (~126 MiB PSS) chiếm phần lớn bộ nhớ; mount FUSE DwarFS chỉ tốn khoảng 22 đến 30 ms (~3% tổng thời gian khởi động). Ở Rust, `CallEngine::new()` gọi đồng bộ `pactl` (~2.3 ms) và `gst-inspect-1.0 webrtcbin` (~5.8 ms khi cache ấm, nhưng có thể tăng lên ~745 ms nếu `XDG_CACHE_HOME` chưa có `gstreamer-1.0/registry.x86_64.bin`).
- **Upsert 5,000 tin SQLite**: Cả hai bên đều bị giới hạn ~90% thời gian bởi câu lệnh `DELETE FROM message_fts WHERE msgId = ?` quét tuyến tính $O(N^2)$ trên cột `msgId UNINDEXED` của bảng ảo FTS5 (khi bỏ bước xóa để đo chẩn đoán insert thuần trên Electron, thời gian giảm từ 2,121.7 ms xuống 208.6 ms). Phần chênh 632 ms còn lại đến từ chi phí N-API và hàng đợi luồng libuv trên 35,000 lệnh bất đồng bộ của `node_sqlite3`.
- **WebSocket AES-256-GCM + zlib**: Bản Rust nhanh hơn 1.42x so với luồng WebCrypto bất đồng bộ mà Zalo PC sử dụng, nhưng chậm hơn 14% so với Node OpenSSL đồng bộ vì `flate2` đang dùng backend `miniz_oxide` thuần Rust (`Compression::fast()`) thay vì `zlib-motley` SIMD của Chromium (đo tách trong Electron gồm `zlib` 26.2 ms và `AES-GCM` 25.9 ms).
- **Signal E2EE và `ParamsEncryptor`**: Ngay cả khi V8 đã liên kết sạch asm.js của `libsignal-protocol.static.js`, mỗi tin E2EE trong Electron vẫn phải qua lời gọi bất đồng bộ `crypto.webcrypto.subtle` và cấp phát đối tượng ProtoBuf/ByteBuffer, còn Rust thực thi đồng bộ trên stack với AES-NI.

Chạy lại đúng bộ benchmark so sánh trên máy Linux có sẵn `/usr/bin/zalo`:

```bash
cargo build --release
python3 scripts/benchmark_vs_electron.py --trials 7 --out-dir /tmp/zalo-bench-results
```

## Kiểm thử và xác minh

```bash
# Kiểm tra biên dịch chặt (chặn toàn bộ cảnh báo) và Clippy
RUSTFLAGS="-D warnings" cargo check --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -A warnings -D clippy::correctness -D clippy::suspicious

# Chạy toàn bộ 171 unit và integration tests trên 7 crates
cargo test --workspace --release --locked

# Kiểm chứng hình thức TLA+ cho Signal E2EE (924 trạng thái, 6/6 bất biến)
./scripts/ci/check-tla.sh

# Kiểm thử CLI và 4 luồng giao diện CPUI trong Xvfb cách ly
./scripts/ci/verify-xvfb.sh

# Kiểm tra tương thích dây mạng trực tiếp Node.js và Rust (20/20 protocol, 15/15 E2EE; cần recovered-src)
node scripts/verify_protocol_interop.mjs
node scripts/verify_e2ee_interop.mjs

# Tái tạo tài nguyên i18n và emoji nén gzip (cần recovered-src)
python3 scripts/extract_zalo_assets.py
```

## CI/CD và phát hành

Quy trình kiểm thử và phát hành chạy tự động trên `ubuntu-latest` qua ba tệp cấu hình:

- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) chạy 3 job song song khi có push vào `master`, pull request, chạy thủ công hoặc gọi qua `workflow_call`:
  - `check-and-lint` kiểm tra shell (`bash -n`, `shellcheck`), `cargo check --workspace --all-targets --locked` với `RUSTFLAGS="-D warnings"` và `cargo clippy` (`clippy::correctness`, `clippy::suspicious`).
  - `formal-e2ee-tla` xác minh mô hình Signal E2EE bằng TLC (`tla2tools.jar` v1.7.4 đã ghim SHA-256).
  - `test-xvfb-and-package` chạy 171 bài kiểm thử release, chạy kiểm thử CLI và Xvfb GUI kèm kiểm tra SQLite, rồi đóng gói thử nghiệm `.tar.gz` và `.deb`.
- [`.github/workflows/release.yml`](.github/workflows/release.yml) gọi `ci.yml`, xác minh lại `SHA256SUMS.txt` và tải gói lên GitHub Release theo cơ chế lũy đẳng khi có thẻ `v*.*.*` hoặc khi chạy `workflow_dispatch` với `dry_run=false`.
- [`.github/dependabot.yml`](.github/dependabot.yml) kiểm tra bản cập nhật hàng tuần cho Cargo và GitHub Actions.

Đóng gói cục bộ và tạo bản phát hành mới:

```bash
# Đóng gói bản phân phối Linux cục bộ (.tar.gz, .deb nếu có dpkg-deb, SHA256SUMS.txt)
./scripts/ci/package-linux.sh --dist dist

# Phát hành phiên bản mới lên GitHub Releases
git tag v26.11.12
git push origin v26.11.12
```

## Tuyên bố miễn trừ trách nhiệm pháp lý

`rust-zalo` là dự án mã nguồn mở độc lập, không chính thức và **không liên kết với VNG Corporation hoặc Zalo**. Tên gọi "Zalo" và các nhãn hiệu liên quan thuộc quyền sở hữu của VNG Corporation và chỉ được nhắc tới để mô tả khả năng tương thích giao thức trên Linux.

Phần mềm được cung cấp **nguyên trạng ("AS IS")** không kèm bất kỳ bảo đảm nào. Tác giả và cộng tác viên không chịu trách nhiệm pháp lý cho mọi thiệt hại, mất dữ liệu, sự cố bảo mật cục bộ hoặc việc tài khoản bị hạn chế/khóa do vi phạm Điều khoản sử dụng của nhà cung cấp dịch vụ. Nếu chủ sở hữu quyền hợp pháp có yêu cầu liên quan đến nhãn hiệu, bản quyền hoặc tệp ánh xạ đi kèm, vui lòng liên hệ qua GitHub Issues hoặc Security Advisories để được rà soát và gỡ bỏ kịp thời.

Xem toàn văn song ngữ Việt/Anh tại **[DISCLAIMER.md](DISCLAIMER.md)** và chính sách bảo mật tại **[SECURITY.md](SECURITY.md)**.
