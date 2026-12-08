# Search conversations

Search conversations lets a user query messages, friends, and groups without Vietnamese diacritics via FTS5, inspect instant matches in the sidebar, jump directly to a matched conversation, and clear that conversation's unread badge.

## Sub-features

- `search-fts5-folded` matches Vietnamese diacritic text from an ASCII/unaccented query (e.g. `ma hoa` matches `mã hóa`).
- `search-jump-conv` clicking a search hit selects that conversation and clears the search box.
- `search-clears-unread` opening an unread conversation (`Nguyễn Minh Anh`, `u_minh_anh`) resets its unread count from `1` to `0` in SQLite.

## How to get to it (user POV)

- Click the sidebar search input (`Tìm kiếm (FTS5 tiếng Việt)...`) and type a query.
- Click a match under `Kết quả (N — X µs FTS5):` to open that conversation.
- Click a conversation row directly in the sidebar list (`Nguyễn Minh Anh`).

## Driving it with control-zalo-rust

Preconditions:

- Launched with `"$CTL" launch --run-id "$RUN_ID" --demo --theme light --tab chats`.
- `"$CTL" doctor --run-id "$RUN_ID"` exits `0`.
- `u_minh_anh` starts with `unread_conv.count = 1`.

- **Capture baseline.** Check unread count before searching. Run `"$CTL" screenshot --run-id "$RUN_ID" --out "/tmp/zalo-rust-proof-$RUN_ID/search/before.png"` and `"$CTL" db --run-id "$RUN_ID" "SELECT userId, count FROM unread_conv WHERE userId='u_minh_anh';"`. Output shows `count=1`.
- **Enter unaccented Vietnamese query.** Focus the search box and type `ma hoa`. Run `"$CTL" click-target --run-id "$RUN_ID" search-box` and `"$CTL" type --run-id "$RUN_ID" "ma hoa"`. The results panel renders `Kết quả (3 — ... µs FTS5):` listing matches from `Lê Đức Huy`, `Nguyễn Minh Anh`, and `Trần Quốc Bảo`.
- **Capture search dropdown proof.** Save the active results state. Run `"$CTL" screenshot --run-id "$RUN_ID" --out "/tmp/zalo-rust-proof-$RUN_ID/search/results.png"`. Screenshot shows the 3 FTS5 hits.
- **Open matched unread conversation.** Click the second hit (`Nguyễn Minh Anh — Hội thoại này đã bật mã h...`). Run `"$CTL" click-target --run-id "$RUN_ID" search-result-2`. The chat header switches to `Nguyễn Minh Anh` (with `Signal E2EE` badge), the search box clears, and the red unread badge `1` disappears.
- **Proof.** Capture the opened conversation and confirm unread reset in SQLite. Run `"$CTL" screenshot --run-id "$RUN_ID" --out "/tmp/zalo-rust-proof-$RUN_ID/search/after.png"` and `"$CTL" db --run-id "$RUN_ID" "SELECT userId, count FROM unread_conv WHERE userId='u_minh_anh';"`. Output shows `count=0`.

## Gotchas

- `search-result-1` for `"ma hoa"` belongs to `g_rust_linux` (already active), so clicking `search-result-1` will not switch away from `g_rust_linux` or clear `u_minh_anh`'s unread badge; use `search-result-2` for `u_minh_anh`, or search `"signal"` to put `u_minh_anh` first.
- `search-box` triggers `global_search` on every character change (`text_input(...).changed()`), so no `Return` keypress is needed.
- If a previous step already opened `u_minh_anh`, its unread count is already `0`; start from a fresh `launch --demo` to prove the `1 -> 0` transition.
