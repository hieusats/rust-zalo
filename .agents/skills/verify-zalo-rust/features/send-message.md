# Send a message

Send a message lets a user compose and send a text message or `/shortcut` quick message into the active conversation, toggle Signal E2EE on the conversation, and confirm that the message appears in the chat stream and persists in encrypted SQLite storage and FTS5 search.

## Sub-features

- `send-text-enter` sends typed text with `Return` and updates the chat bubble and sidebar preview.
- `send-shortcut-expand` expands a `/shortcut` (such as `/chao`) into its full quick-message text on send.
- `send-e2ee-toggle` toggles Signal E2EE (`E2EE` / `E2EE ON`) for the active conversation and persists `e2eeEnabled`.
- `send-persists-sqlite` writes the new message into `message`, `message_fts`, and `conversation.lastPreview`.

## How to get to it (user POV)

- Click the composer input at the bottom of the active chat (`Nhập @, tin nhắn tới ...`), type a message, and press `Return`.
- Click the composer input, type a message, and click the blue `Gửi` button.
- Click the `E2EE` button on the composer toolbar to enable Signal E2EE before sending.

## Driving it with control-zalo-rust

Preconditions:

- Launched with `"$CTL" launch --run-id "$RUN_ID" --demo --theme light --tab chats`.
- `"$CTL" doctor --run-id "$RUN_ID"` exits `0` with `messages=11` and `g_rust_linux` active.

- **Capture baseline.** Record the initial UI and DB counts. Run `"$CTL" screenshot --run-id "$RUN_ID" --out "/tmp/zalo-rust-proof-$RUN_ID/send-message/before.png"` and `"$CTL" db --run-id "$RUN_ID" "SELECT COUNT(*) AS msg_count FROM message; SELECT userId, e2eeEnabled, lastPreview FROM conversation WHERE userId='g_rust_linux';"`. Baseline shows `msg_count=11` and `e2eeEnabled=0`.
- **Send plain text via Enter.** Focus the composer, type a unique marker, and submit. Run `"$CTL" click-target --run-id "$RUN_ID" composer`, `"$CTL" type --run-id "$RUN_ID" "Kiem thu gui tin nhan"`, and `"$CTL" key --run-id "$RUN_ID" Return`. An outgoing bubble `"Kiem thu gui tin nhan"` appears at the bottom of `Rust Linux Core Team` and the sidebar preview updates.
- **Send `/chao` quick-message shortcut.** Focus the composer, enter `/chao`, and press `Return`. Run `"$CTL" click-target --run-id "$RUN_ID" composer`, `"$CTL" type --run-id "$RUN_ID" "/chao"`, and `"$CTL" key --run-id "$RUN_ID" Return`. The sent message expands to `"Chào bạn! Mình có thể hỗ trợ gì cho bạn hôm nay? 😊"`.
- **Toggle E2EE on the chat.** Click the composer toolbar E2EE button. Run `"$CTL" click-target --run-id "$RUN_ID" e2ee-toggle`. The button flips from `E2EE` to `E2EE ON` and `conversation.e2eeEnabled` becomes `1`.
- **Proof.** Capture the resulting window and confirm persisted rows in SQLite. Run `"$CTL" screenshot --run-id "$RUN_ID" --out "/tmp/zalo-rust-proof-$RUN_ID/send-message/after.png"` and `"$CTL" db --run-id "$RUN_ID" "SELECT COUNT(*) AS msg_count FROM message; SELECT convId, contentFolded FROM message_fts WHERE contentFolded LIKE '%kiem thu%' OR contentFolded LIKE '%ho tro%' ORDER BY timestampMs DESC; SELECT userId, e2eeEnabled, lastPreview FROM conversation WHERE userId='g_rust_linux';"`. `msg_count` is `13`, both messages appear in `message_fts`, and `e2eeEnabled` is `1`.

## Gotchas

- `xdotool type` injects ASCII cleanly in Xvfb without an IME; use ASCII or diacritic-free test strings unless testing a live IBus/Fcitx5 session, and remember FTS5 indexes folded lowercase text in `message_fts.contentFolded`.
- Sending `/chao` only expands when the entire trimmed message equals an exact registered shortcut (`/chao` or `/meet` in Demo Workspace).
- Message bodies in the `message` table are encrypted (`v1:...` AES-256-CBC); query `message_fts.contentFolded` or `conversation.lastPreview` for plaintext SQLite assertions.
- In `--demo` mode, `send_text_message` persists locally and does not post to live Zalo servers (`!sess.is_demo` guard in `src/app.rs`), though app startup still issues a background `getServerInfo` request.
