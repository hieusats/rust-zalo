# Chính sách bảo mật (Security Policy)

Tài liệu này mô tả cách báo cáo lỗ hổng bảo mật cho `rust-zalo`, kiến trúc bảo mật hiện tại, các giới hạn bảo mật cần biết trước khi sử dụng trên tài khoản thật và hướng dẫn tự tăng cường an toàn trên Linux.

> [!IMPORTANT]
> `rust-zalo` là ứng dụng khách không chính thức và **chưa trải qua cuộc kiểm toán bảo mật độc lập (third-party security audit)**. Không sử dụng ứng dụng này cho các liên lạc yêu cầu mức bảo đảm mật mã cấp kiểm toán. Xem thêm tuyên bố pháp lý tại [DISCLAIMER.md](DISCLAIMER.md).

## 1. Phiên bản được hỗ trợ

| Nhánh / Phiên bản | Trạng thái hỗ trợ bảo mật |
|---|---|
| Nhánh `master` (mới nhất) | Có hỗ trợ |
| Bản phát hành gắn thẻ mới nhất (`v*.*.*`) | Có hỗ trợ |
| Các bản biên dịch hoặc commit cũ hơn | Không hỗ trợ |

## 2. Báo cáo lỗ hổng bảo mật

**Vui lòng không mở GitHub Issue công khai cho các lỗ hổng bảo mật.**

Hãy báo cáo riêng tư qua [GitHub Private Vulnerability Reporting](https://github.com/hieusats/rust-zalo/security/advisories/new) kèm các thông tin sau:

1. Phiên bản hoặc mã commit bị ảnh hưởng (`git rev-parse HEAD`).
2. Mô tả lỗ hổng, phạm vi tác động và các bước tái hiện chi tiết (tránh đính kèm cookie phiên, `zpw_sek`, `dkey` hoặc tin nhắn cá nhân thật).
3. Đề xuất hướng khắc phục hoặc bản vá (nếu có).

Thời gian phản hồi mục tiêu là trong vòng 48 đến 72 giờ kể từ khi tiếp nhận báo cáo.

## 3. Mô hình bảo mật hiện tại

### 3.1. Kết nối mạng và quyền riêng tư

- **Kết nối trực tiếp qua TLS (`rustls`)**: Ứng dụng chỉ trao đổi dữ liệu trực tiếp với hạ tầng máy chủ Zalo (`*.zalo.me`, `*.zaloapp.com`, `*.zadn.vn`) thông qua HTTPS và WebSocket bảo mật (`wss://`).
- **Không telemetry bên thứ ba**: Không tích hợp dịch vụ theo dõi, phân tích hành vi, báo lỗi từ xa (Sentry) hay máy chủ trung gian ngoài hệ thống của Zalo.
- **Tách riêng luồng tải CDN**: Máy khách `http_cdn` trong [`crates/zalo-net`](crates/zalo-net) dùng để tải ảnh đại diện và media không gắn `cookie_jar`, không gửi `Origin` hay cookie phiên đăng nhập.
- **Hỗ trợ Proxy**: Hỗ trợ cấu hình `proxy_url` (HTTP/SOCKS) trong phần Cài đặt.
- **Ràng buộc giao thức kế thừa từ máy chủ**: Để tương thích dây mạng với máy chủ Zalo PC `v697`, [`crates/zalo-protocol`](crates/zalo-protocol) phải dùng một số phép toán cũ do phía máy chủ quy định (chẳng hạn MD5 `sign_key`, AES-CBC với IV toàn 0 ở `ParamsEncryptor` và `ZpwSekCipher`). Đây là ràng buộc tương thích giao thức từ phía máy chủ và luôn chạy bên trong lớp truyền tải TLS.

### 3.2. Lưu trữ cục bộ trên đĩa (`~/.local/share/zalo-rust/`)

- **Mã hóa cấp trường trong SQLite**: Nội dung tin nhắn trong bảng `message` và bí mật phiên trong `"async-store"` được mã hóa AES-256-CBC thông qua `StorageCipher`, tự động xoay khóa theo `dkey` sau khi đăng nhập (`rekey_cipher`).
- **Xóa sạch khi đăng xuất**: Thao tác đăng xuất (`clear_user_data`) xóa toàn bộ dữ liệu tài khoản, hội thoại, tin nhắn, chỉ mục FTS5 và bảng khóa E2EE cục bộ trong khi chỉ giữ lại cấu hình giao diện chung.

### 3.3. Mã hóa đầu cuối Signal E2EE (`crates/zalo-e2ee`)

- Cài đặt thuần Rust tương thích dây mạng Signal Protocol v3 (X3DH, Double Ratchet, Group SenderKey `0x04`, Safety Number 60 chữ số).
- Đã kiểm chứng mô hình hình thức trạng thái Ratchet bằng TLA+ ([`E2eeRatchet.tla`](.agents/skills/verify-e2ee-ratchet/spec/E2eeRatchet.tla), 924 trạng thái, 6/6 bất biến) và kiểm thử tương thích hai chiều 15/15 với `libsignal-protocol.static.js`.
- Áp dụng giới hạn chống cạn kiệt bộ nhớ và chống phát lại (tối đa 40 phiên lưu trữ cũ, giới hạn số khóa bỏ qua, từ chối gói giả mạo trước khi tiêu thụ khóa một lần hoặc trạng thái chuỗi).

## 4. Các giới hạn và rủi ro bảo mật đã biết

Người dùng cần nắm rõ bốn giới hạn thực tế sau đây trước khi đăng nhập tài khoản chính:

1. **Khóa bảo vệ phiên cục bộ suy dẫn từ định danh máy (chưa dùng OS Keyring / mật khẩu chính)**:
   Phiên đăng nhập (`login_session_v1` chứa cookie, `zpw_sek`, `dkey`) được mã hóa bằng khóa gốc tạo từ IMEI cục bộ của máy Linux, không tích hợp `Secret Service` / `gnome-keyring` / `kwallet` / TPM. Do đó, mọi tiến trình chạy dưới cùng tài khoản hệ điều hành Linux (hoặc kẻ tấn công có quyền đọc `zalo_v26.db` cùng thông tin máy) đều có thể giải mã phiên đăng nhập.
2. **Chỉ mục tìm kiếm FTS5, media, cache ảnh đại diện và tệp log lưu ở dạng không mã hóa**:
   Bảng ảo `message_fts` trong `zalo_v26.db` lưu văn bản tin nhắn đã bỏ dấu để phục vụ tìm kiếm tiếng Việt dưới 1 ms. Thư mục tệp đính kèm (`media/`), cache ảnh đại diện (`cache/avatars/`) và nhật ký xoay vòng (`logs/log.log`) nằm ở dạng văn bản/tệp thường trên đĩa.
3. **Quyền tệp kế thừa theo `umask` của hệ điều hành**:
   Ứng dụng hiện chưa tự động đặt `chmod 700` cho thư mục dữ liệu hoặc `chmod 600` cho tệp cơ sở dữ liệu. Trên máy Linux dùng chung nhiều người dùng với `umask 0022`, người dùng cục bộ khác có thể đọc được tệp nếu thư mục `$HOME` không bị khóa quyền.
4. **E2EE chưa qua kiểm toán mật mã độc lập**:
   Mặc dù đã qua kiểm chứng TLA+ và kiểm thử tương thích, mã nguồn mật mã trong `crates/zalo-e2ee` vẫn là bản cài đặt cộng đồng chưa được kiểm toán bởi đơn vị chuyên nghiệp và chưa có cơ chế xóa bộ nhớ nhạy cảm bằng `zeroize` toàn diện ở mọi lớp đệm trung gian.

## 5. Khuyến nghị bảo mật cho người dùng Linux

- **Bật mã hóa toàn ổ đĩa** (LUKS / `dm-crypt`) trên máy trạm và laptop Linux.
- **Siết chặt quyền thư mục dữ liệu** ngay sau lần chạy đầu tiên:
  ```bash
  chmod 700 ~/.local/share/zalo-rust
  chmod 600 ~/.local/share/zalo-rust/*.db
  ```
- **Đối chiếu Safety Number 60 chữ số** qua kênh liên lạc khác trước khi tin cậy cuộc trò chuyện Signal E2EE.
- **Tuyệt đối không chia sẻ** các tệp `zalo_v26.db`, `accounts_registry.json`, `logs/log.log` hoặc ảnh chụp màn hình chứa mã QR đăng nhập khi gửi báo lỗi.
- **Ưu tiên chế độ `--demo` hoặc tài khoản thử nghiệm** khi kiểm thử phiên bản phát triển mới.

## 6. Ngoài phạm vi xử lý

Các vấn đề sau nằm ngoài phạm vi bảo mật của dự án `rust-zalo`:

- Lỗ hổng phía máy chủ, API hoặc dịch vụ chính thức của Zalo (vui lòng báo cáo trực tiếp cho chương trình bảo mật của VNG Corporation).
- Kịch bản kẻ tấn công đã có sẵn quyền truy cập `root` hoặc quyền thực thi dưới cùng tài khoản người dùng Linux đang chạy ứng dụng.
- Các bản phân phối dựng lại bởi bên thứ ba không thể đối chiếu mã băm `SHA256SUMS.txt` từ GitHub Releases chính thức của kho nguồn này.
