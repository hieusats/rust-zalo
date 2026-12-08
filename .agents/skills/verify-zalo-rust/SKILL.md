---
name: verify-zalo-rust
description: "Drive and prove real user-facing behavior of Zalo Rust (CPUI Linux native desktop GUI and CLI) in an isolated Xvfb display with disposable SQLite storage, screenshots, and read-only DB assertions. Use whenever verifying UI flows, storage persistence, search, E2EE toggles, todos, themes, or CLI modes in rust-zalo."
---

# Verify Zalo Rust

Drive the real `zalo-rust` binary (`src/main.rs`, CPUI 0.1.4 Linux desktop + CLI) inside an isolated Xvfb X11 display against a disposable `--data-dir`, capturing action + result screenshots and read-only SQLite proof.

Read [`features/README.md`](features/README.md) before driving a feature, then follow the matching feature recipe.

## Launch

Build the release binary once if missing (`cargo build --release`, producing `./target/release/zalo-rust`), then start an isolated verification instance with the shipped helper:

```bash
CTL=".agents/skills/verify-zalo-rust/scripts/control-zalo-rust"
RUN_ID="verify-$(date +%s)-$$"
"$CTL" launch --run-id "$RUN_ID" --demo --theme light --tab chats
```

What `launch` does:
- Allocates a free Xvfb display (`:50`..`:150`, `1280x800x24`, `-nolisten tcp`) and creates disposable state in `/tmp/zalo-rust-verify-<RUN_ID>/data/`.
- Unsets `WAYLAND_DISPLAY` (`env -u WAYLAND_DISPLAY`) so `cpui`/`winit` binds strictly to Xvfb and never opens a window on the user's live Wayland/X11 desktop.
- Always passes `--multi-instance` (bypasses `$XDG_RUNTIME_DIR/zalo-rust.sock` single-instance lock) and `--data-dir /tmp/zalo-rust-verify-<RUN_ID>/data` (never touches `~/.local/share/zalo-rust/zalo_v26.db`).
- Waits until the window titled `"Zalo Rust 26.11.12 — Linux CPUI Native"` maps **and** SQLite finishes initializing all 89 tables (plus seeded `conversation` rows when `--demo` is set).
- Creates a separate proof artifacts directory at `/tmp/zalo-rust-proof-<RUN_ID>/` (or `--artifacts-dir DIR`) that survives teardown.

For one-shot CLI modes (`--benchmark`, `--render-offscreen`, `--headless --auto-exit-ms`, `--self-test`), no long-lived Xvfb server is needed — run them through `"$CTL" cli -- ...`.

## Doctor

Run this read-only health check immediately after `launch` and whenever anything looks off:

```bash
"$CTL" doctor --run-id "$RUN_ID"
```

`doctor` exits `0` only if all checks pass:
- Recorded `XVFB_PID` and `APP_PID` are alive (and reports live `VmRSS` in KiB).
- Window `WID` exists on the isolated display with title `"Zalo Rust 26.11.12 — Linux CPUI Native"` and expected geometry (`1220x760`, or `780x640` with `--compact`).
- Binary mtime matches the launched `./target/release/zalo-rust` build (warns if rebuilt after launch).
- `DATA_DIR` is under `/tmp/zalo-rust-verify-*` (never the user's real XDG data dir).
- `zalo_v26.db` has all `89` user tables and reports live counts of `conversation`, `message`, `todo`, and `e2ee_session` rows.
- Confirms the run did not hijack the host single-instance socket (`--multi-instance`).

Refuse to drive any instance whose `doctor` check fails or that was not launched by this verification run.

## Drive

`cpui` renders directly to a CPU framebuffer over X11/Wayland with no browser DOM or accessibility tree. Drive the isolated `1220x760` X11 window through `control-zalo-rust`:

```bash
# Click a named 1220x760 UI target (focuses the isolated window first)
"$CTL" click-target --run-id "$RUN_ID" composer

# Click raw window-relative coordinates when interacting with dynamic content
"$CTL" click --run-id "$RUN_ID" 560 735

# Type text or send an X11 keysym (Return, Escape, BackSpace, ctrl+a)
"$CTL" type --run-id "$RUN_ID" "Xin chao verify"
"$CTL" key --run-id "$RUN_ID" Return

# Capture PNG screenshot of the exact app window
"$CTL" screenshot --run-id "$RUN_ID" --out "/tmp/zalo-rust-proof-$RUN_ID/after.png"

# Read-only SQLite query proving persisted side effects
"$CTL" db --run-id "$RUN_ID" "SELECT convId, contentFolded FROM message_fts ORDER BY timestampMs DESC LIMIT 5;"

# One-shot CLI surface with automatic disposable --data-dir + --multi-instance
"$CTL" cli -- --demo --theme dark --render-offscreen "/tmp/zalo-rust-proof-$RUN_ID/dark.png"

# CLI modes that do not accept --data-dir (pass --no-data-dir)
"$CTL" cli --no-data-dir -- --benchmark
```

Named `1220x760` targets defined in `control-zalo-rust` (derived from fixed rail/sidebar/composer widths in `src/app.rs` and verified on Xvfb):
- Left rail (`x=32`): `tab-chats` `(32,103)`, `tab-contacts` `(32,157)`, `tab-todo` `(32,211)`, `tab-cloud` `(32,265)`, `tab-tools` `(32,319)`, `lang-toggle` `(32,589)`, `theme-toggle` `(32,630)`, `settings-btn` `(32,678)`.
- Sidebar (`x=64..364`): `search-box` `(190,22)`, `search-result-1` `(190,76)`, `search-result-2` `(190,102)`, `conv-row-1` `(190,145)`, `conv-row-2` `(190,200)`, `conv-row-3` `(190,255)`.
- Chat area: `composer` `(560,735)`, `send-btn` `(895,735)`, `e2ee-toggle` `(895,700)`.
- To-Do tab: `todo-new-btn` `(1135,36)`, `todo-checkbox-1` `(104,105)`.
- Tools tab: `tools-benchmark-btn` `(310,296)`, `tools-qm-shortcut` `(140,638)`, `tools-qm-content` `(550,638)`, `tools-qm-add` `(1145,638)`.

## Evidence

Save every proof artifact under `/tmp/zalo-rust-proof-<RUN_ID>/<feature-id>/` (outside `/tmp/zalo-rust-verify-<RUN_ID>/` so cleanup preserves it).

Proof standards:
- Exercise the real user path (GUI input in Xvfb or real CLI flags), never internal Rust setters or synthetic DB writes.
- Capture **both** the action/before state and the resulting state (`before.png` + `after.png`), not just the final frame.
- Verify persisted side effects via a read-only second view (`control-zalo-rust db ...` checking `message`, `message_fts`, `conversation`, `unread_conv`, `todo`, or `meta` rows; or file size/PNG magic for `--render-offscreen`; or parsed JSON + exit code for `--benchmark`).
- Record feature ID, entry point used, exact commands, exit codes, and artifact paths.
- **Network honesty (observed behavior, not assumptions):**
  - `--demo` skips live message/sync API calls (`!sess.is_demo` guard), **but** `ZaloCpuiApp::bootstrap_network_once` (`src/app.rs:213-220`) still issues a background `GET https://wpa.zalo.me/api/login/getServerInfo` on startup. It fails gracefully offline without blocking demo flows.
  - Launching without `--demo` (Login screen) additionally calls live `wpa.zalo.me` `reqqr` and long-polls `chk_wait_scan`.
  - `--headless` calls live `getServerInfo` on startup before idling.
  - `--self-test` runs steps `[1/7]`–`[4/7]` and `[7/7]` locally, and hits **live production `wpa.zalo.me`** in `[5/7]` (`getServerInfo`) and `[6/7]` (`reqqr`). Do not claim `--self-test` is offline; treat network failures on steps 5–6 as live-network dependency failures, not local regressions.
  - `--benchmark` is 100% local/offline (uses an in-memory SQLite DB).

## Cleanup

Always tear down after every run (including failed runs):

```bash
"$CTL" cleanup --run-id "$RUN_ID"
```

What `cleanup` does:
- Reads `APP_PID` and `XVFB_PID` from `/tmp/zalo-rust-verify-<RUN_ID>/state.env` and terminates **only those exact PIDs** (SIGTERM, then SIGKILL if needed). Never kills by process name (`pkill`/`killall`).
- Deletes `/tmp/zalo-rust-verify-<RUN_ID>/` (disposable SQLite DB, media, logs, `state.env`).
- **Never** touches `/tmp/zalo-rust-proof-<RUN_ID>/` (proof artifacts survive cleanup).

After cleanup, verify the proof files still exist in `/tmp/zalo-rust-proof-<RUN_ID>/`.

## Helpers

- [`.agents/skills/verify-zalo-rust/scripts/control-zalo-rust`](scripts/control-zalo-rust) — executable Bash helper implementing `launch`, `doctor`, `screenshot`, `click`, `click-target`, `type`, `key`, `db`, `cli`, and `cleanup`. Run `.agents/skills/verify-zalo-rust/scripts/control-zalo-rust --help` for full flags.
- Required host tools: `Xvfb`, `xdotool`, `import` (ImageMagick), `sqlite3`, `cargo`.
