# Theme, language, and CLI modes

Theme, language, and CLI modes let a user toggle Light/Dark appearance and VI/EN language persistently in the desktop UI, render zero-display offscreen CPUI PNG frames, run offline performance benchmarks, and run the headless daemon or end-to-end self-test.

## Sub-features

- `ui-toggle-theme` switches Light <-> Dark from the left rail moon/sun button and persists `"theme":"Dark"` in SQLite `meta` (`app_settings_v1`).
- `ui-toggle-lang` switches `VI` <-> `EN` from the left rail pill and persists `"language":"English"` in SQLite `meta`.
- `cli-render-offscreen` renders a crisp `1220x760` (or `780x640` with `--launch-compact-app`) PNG without X11 or Wayland.
- `cli-benchmark` runs the offline 89-table SQLite + FTS5 + Crypto + Signal E2EE benchmark and prints valid JSON.
- `cli-headless-timed` starts the headless daemon and exits cleanly after `--auto-exit-ms`.

## How to get to it (user POV)

- Click the moon/sun icon on the bottom of the blue left rail to toggle Light/Dark theme.
- Click the `VI`/`EN` pill on the bottom of the blue left rail to switch language.
- Run `./target/release/zalo-rust --demo --theme dark --render-offscreen <path.png>`.
- Run `./target/release/zalo-rust --benchmark`.
- Run `./target/release/zalo-rust --headless --multi-instance --data-dir <dir> --auto-exit-ms 1500`.

## Driving it with control-zalo-rust

Preconditions:

- For GUI toggles: launched with `"$CTL" launch --run-id "$RUN_ID" --demo --theme light --tab chats` and `"$CTL" doctor --run-id "$RUN_ID"` passes.
- For CLI checks: `./target/release/zalo-rust` is built.

- **Capture GUI baseline.** Save Light/VI UI and settings JSON. Run `"$CTL" screenshot --run-id "$RUN_ID" --out "/tmp/zalo-rust-proof-$RUN_ID/theme-cli/light-vi.png"` and `"$CTL" db --run-id "$RUN_ID" "SELECT value FROM meta WHERE key='app_settings_v1';"`. Initially `app_settings_v1` is absent (defaults Light/Vietnamese).
- **Toggle Dark theme and English.** Click both left-rail switches. Run `"$CTL" click-target --run-id "$RUN_ID" theme-toggle` and `"$CTL" click-target --run-id "$RUN_ID" lang-toggle`. Window switches to dark palette and English labels (`All`, `Unread`, `Groups`, `Send`).
- **Verify GUI persistence.** Capture screenshot and SQLite settings. Run `"$CTL" screenshot --run-id "$RUN_ID" --out "/tmp/zalo-rust-proof-$RUN_ID/theme-cli/dark-en.png"` and `"$CTL" db --run-id "$RUN_ID" "SELECT value FROM meta WHERE key='app_settings_v1';"`. JSON contains `"theme":"Dark"` and `"language":"English"`.
- **Render offscreen PNG via CLI.** Run `"$CTL" cli -- --demo --theme dark --launch-compact-app --render-offscreen "/tmp/zalo-rust-proof-$RUN_ID/theme-cli/offscreen-compact.png"` followed by `file "/tmp/zalo-rust-proof-$RUN_ID/theme-cli/offscreen-compact.png"`. Exit code `0`; output reports `PNG image data, 780 x 640`.
- **Run offline benchmark via CLI.** Run `"$CTL" cli --no-data-dir -- --benchmark > "/tmp/zalo-rust-proof-$RUN_ID/theme-cli/benchmark.json"`. Exit code `0`; JSON has `"sqlite_89_tables_verified": 89` and non-zero throughput metrics.

## Gotchas

- `--benchmark` and `--self-test` exit early in `src/main.rs` before opening `--data-dir`; pass `--no-data-dir` to `"$CTL" cli` when invoking them (passing `--data-dir` is harmless to clap, but `--no-data-dir` avoids creating an unused temp folder).
- `--self-test` hits live `https://wpa.zalo.me` in steps `[5/7]` and `[6/7]` (`getServerInfo` and `reqqr`); only invoke it when network access to Zalo production endpoints is intentional and available.
- `--headless` also calls `getServerInfo` asynchronously at startup before waiting for `--auto-exit-ms`.
- `--theme dark` on the CLI overrides the in-memory theme for the session without writing `app_settings_v1` until the user toggles a setting in the UI.
