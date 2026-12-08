# Zalo Rust verification map

This directory is the maintained source for verifying the user-facing behavior of `zalo-rust` (CPUI Linux desktop GUI and CLI). Read this index before driving the app, then follow the matching feature file.

## Baseline preconditions

- Build `./target/release/zalo-rust` (`cargo build --release`) when source files have changed.
- Set `CTL=".agents/skills/verify-zalo-rust/scripts/control-zalo-rust"` and a unique `RUN_ID`.
- Launch with `"$CTL" launch --run-id "$RUN_ID" --demo --theme light --tab chats` so every run gets its own Xvfb display (`WAYLAND_DISPLAY` unset), `--multi-instance`, and disposable `--data-dir /tmp/zalo-rust-verify-$RUN_ID/data`.
- Demo seeding populates 89 SQLite tables, 6 conversations (`g_rust_linux` active by default, `cloud_of_me`, `u_minh_anh` with 1 unread message and active Signal E2EE session, `u_quoc_bao`, `u_thao_vy`, `g_release_26`), 11 messages, 3 todos (`todo_1` done, `todo_2` & `todo_3` open), and 2 quick messages (`/chao`, `/meet`).
- Run `"$CTL" doctor --run-id "$RUN_ID"` before driving and require exit code `0`.
- Never drive an instance that was not started by this verification run, and never point `--data-dir` at `~/.local/share/zalo-rust`.

## Driving conventions

- Start each recipe from a clean launched baseline instance unless preconditions state a different launch flag (`--tab`, `--theme`, `--compact`).
- Treat every command and target name as literal.
- Drive GUI actions exclusively through `"$CTL" click-target`, `"$CTL" click`, `"$CTL" type`, and `"$CTL" key` on the isolated Xvfb display.
- Drive one-shot CLI commands through `"$CTL" cli -- ...` (or `--no-data-dir` for `--benchmark` / `--self-test`).
- Store proof artifacts in `/tmp/zalo-rust-proof-$RUN_ID/<feature>/` and always run `"$CTL" cleanup --run-id "$RUN_ID"` afterward (which removes disposable state while preserving proof artifacts).

## Proof and skip reporting

- Capture both the action/before state and the resulting state, not only the final screen.
- GUI proof includes before/after window screenshots (`control-zalo-rust screenshot`) showing the `"Zalo Rust"` UI plus a read-only SQLite query (`control-zalo-rust db`) confirming persisted side effects.
- CLI proof includes the exact command, stdout, stderr, exit code, and any generated output file (e.g., PNG dimensions from `file`).
- Record the feature ID and entry point used alongside every artifact.
- Report an unreachable path with the attempted command and the unmet precondition. Do not report a skipped entry point as verified through another path.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behavior, followed by exactly four H2 sections in this order:

1. `Sub-features` — short IDs with one line per behavior.
2. `How to get to it (user POV)` — every user entry point.
3. `Driving it with control-zalo-rust` — starts with `Preconditions:` and pairs each user action with an exact command and observable result.
4. `Gotchas` — traps that can waste or invalidate a verification run.

## Features

- [Send a message](./send-message.md) covers text send, `/shortcut` quick-message expansion, E2EE toggle, and SQLite + FTS5 persistence.
- [Search conversations](./search-conversations.md) covers Vietnamese diacritic-folded FTS5 search, opening a matched chat, and unread-counter clearing.
- [Manage Zalo To-Do](./todo-management.md) covers switching to To-Do via rail or CLI `--tab todo`, toggling completion, and verifying `todo` persistence.
- [Theme, language, and CLI modes](./theme-and-offscreen-cli.md) covers Light/Dark theme and VI/EN switching in GUI plus `--render-offscreen`, `--benchmark`, `--headless`, and `--self-test` CLI surfaces.
