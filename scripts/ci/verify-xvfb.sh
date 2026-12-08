#!/usr/bin/env bash
set -euo pipefail

# Deterministic isolated CLI + Xvfb GUI + SQLite E2E verification suite for Zalo Rust.
# Runs offline-hermetically by default (skips live wpa.zalo.me --self-test unless --with-live-selftest).
# Cleans up every launched Xvfb/app run on exit via trap while preserving proof screenshots.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CTL="$REPO_ROOT/.agents/skills/verify-zalo-rust/scripts/control-zalo-rust"

BIN_PATH="$REPO_ROOT/target/release/zalo-rust"
PROOF_DIR="${PROOF_DIR:-/tmp/zalo-rust-ci-proof}"
WITH_LIVE_SELFTEST=0
ACTIVE_RUN_IDS=()

usage() {
  cat <<'EOF'
Usage: verify-xvfb.sh [options]

Options:
  --bin PATH            Path to zalo-rust binary (default: ./target/release/zalo-rust)
  --proof-dir DIR       Output directory for screenshots and logs (default: $PROOF_DIR or /tmp/zalo-rust-ci-proof)
  --with-live-selftest  Also run --self-test (contacts live wpa.zalo.me; opt-in only)
  -h, --help            Show this help message
EOF
}

cleanup_all() {
  if [ "${#ACTIVE_RUN_IDS[@]}" -eq 0 ]; then
    return 0
  fi
  local rid
  for rid in "${ACTIVE_RUN_IDS[@]}"; do
    "$CTL" cleanup --run-id "$rid" >/dev/null 2>&1 || true
  done
}
trap cleanup_all EXIT

require_cmd() {
  local cmd="$1"
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command '$cmd' is not installed or not on PATH" >&2
    exit 1
  fi
}

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --bin)
        BIN_PATH="$2"
        shift 2
        ;;
      --proof-dir)
        PROOF_DIR="$2"
        shift 2
        ;;
      --with-live-selftest)
        WITH_LIVE_SELFTEST=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        echo "ERROR: unknown option '$1'" >&2
        usage >&2
        exit 1
        ;;
    esac
  done
}

sql_scalar() {
  local run_id="$1"
  local sql="$2"
  "$CTL" db --run-id "$run_id" "$sql" | sed -n '2p'
}

wait_sql_eq() {
  local run_id="$1"
  local sql="$2"
  local expected="$3"
  local label="$4"
  local attempts="${5:-25}"
  local actual=""
  local i

  for ((i = 1; i <= attempts; i++)); do
    actual="$(sql_scalar "$run_id" "$sql" || true)"
    if [ "$actual" = "$expected" ]; then
      echo "OK   ${label}: ${actual}"
      return 0
    fi
    sleep 0.1
  done

  echo "FAIL ${label}: expected '${expected}', got '${actual}'" >&2
  return 1
}

wait_sql_ge() {
  local run_id="$1"
  local sql="$2"
  local min_val="$3"
  local label="$4"
  local attempts="${5:-25}"
  local actual=""
  local i

  for ((i = 1; i <= attempts; i++)); do
    actual="$(sql_scalar "$run_id" "$sql" || true)"
    if [[ "$actual" =~ ^[0-9]+$ ]] && [ "$actual" -ge "$min_val" ]; then
      echo "OK   ${label}: ${actual} (>= ${min_val})"
      return 0
    fi
    sleep 0.1
  done

  echo "FAIL ${label}: expected >= ${min_val}, got '${actual}'" >&2
  return 1
}

start_gui_run() {
  local run_id="$1"
  local artifacts_dir="$2"
  ACTIVE_RUN_IDS+=("$run_id")
  "$CTL" launch \
    --run-id "$run_id" \
    --bin "$BIN_PATH" \
    --demo \
    --theme light \
    --tab chats \
    --artifacts-dir "$artifacts_dir"
  "$CTL" doctor --run-id "$run_id"
}

finish_gui_run() {
  local run_id="$1"
  "$CTL" cleanup --run-id "$run_id"
}

verify_cli_modes() {
  echo "=== [1/5] CLI modes (--benchmark, --render-offscreen, --headless) ==="

  local bench_json="$PROOF_DIR/cli/benchmark.json"
  "$CTL" cli --bin "$BIN_PATH" --no-data-dir -- --benchmark >"$bench_json"
  python3 - "$bench_json" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)

tables = data.get("sqlite_89_tables_verified")
assert tables == 89, f"expected sqlite_89_tables_verified == 89, got {tables!r}"
assert data.get("insert_msgs_per_sec", 0) > 0, "expected positive insert_msgs_per_sec"
print(
    f"OK   cli --benchmark: sqlite_89_tables_verified={tables} "
    f"insert_msgs_per_sec={data['insert_msgs_per_sec']:.1f}"
)
PY

  local offscreen_png="$PROOF_DIR/offscreen-compact.png"
  "$CTL" cli --bin "$BIN_PATH" -- \
    --demo --theme dark --launch-compact-app --render-offscreen "$offscreen_png"
  local file_desc
  file_desc="$(file "$offscreen_png")"
  if [[ "$file_desc" != *"PNG image data, 780 x 640"* ]]; then
    echo "FAIL offscreen PNG check: unexpected file output: $file_desc" >&2
    exit 1
  fi
  echo "OK   cli --render-offscreen: $file_desc"

  local headless_log="$PROOF_DIR/cli/headless.log"
  "$CTL" cli --bin "$BIN_PATH" -- \
    --headless --auto-exit-ms 1200 "zalo://conversation?phone=0901234567" >"$headless_log" 2>&1
  echo "OK   cli --headless --auto-exit-ms 1200 exited 0"

  if [ "$WITH_LIVE_SELFTEST" -eq 1 ]; then
    echo "=== [opt-in] Live --self-test ==="
    "$CTL" cli --bin "$BIN_PATH" --no-data-dir -- --self-test | tee "$PROOF_DIR/cli/self-test.log"
  fi
}

verify_send_message() {
  echo "=== [2/5] Xvfb recipe: send-message ==="
  local run_id="ci-send-message-$$"
  local out_dir="$PROOF_DIR/send-message"

  start_gui_run "$run_id" "$out_dir"
  "$CTL" screenshot --run-id "$run_id" --out "$out_dir/before.png"

  wait_sql_eq "$run_id" "SELECT COUNT(*) FROM message;" "11" "send-message baseline message count"
  wait_sql_eq "$run_id" "SELECT e2eeEnabled FROM conversation WHERE userId='g_rust_linux';" "0" "send-message baseline e2eeEnabled"

  "$CTL" click-target --run-id "$run_id" composer
  "$CTL" type --run-id "$run_id" "Kiem thu gui tin nhan"
  "$CTL" key --run-id "$run_id" Return

  "$CTL" click-target --run-id "$run_id" composer
  "$CTL" type --run-id "$run_id" "/chao"
  "$CTL" key --run-id "$run_id" Return

  "$CTL" click-target --run-id "$run_id" e2ee-toggle

  wait_sql_eq "$run_id" "SELECT COUNT(*) FROM message;" "13" "send-message final message count"
  wait_sql_eq "$run_id" "SELECT e2eeEnabled FROM conversation WHERE userId='g_rust_linux';" "1" "send-message final e2eeEnabled"
  wait_sql_ge "$run_id" "SELECT COUNT(*) FROM message_fts WHERE contentFolded LIKE '%kiem thu%';" 1 "send-message FTS5 'kiem thu'"
  wait_sql_ge "$run_id" "SELECT COUNT(*) FROM message_fts WHERE contentFolded LIKE '%ho tro%';" 1 "send-message FTS5 'ho tro'"

  "$CTL" screenshot --run-id "$run_id" --out "$out_dir/after.png"
  finish_gui_run "$run_id"
}

verify_search_conversations() {
  echo "=== [3/5] Xvfb recipe: search-conversations ==="
  local run_id="ci-search-conversations-$$"
  local out_dir="$PROOF_DIR/search-conversations"

  start_gui_run "$run_id" "$out_dir"
  "$CTL" screenshot --run-id "$run_id" --out "$out_dir/before.png"

  wait_sql_eq "$run_id" "SELECT count FROM unread_conv WHERE userId='u_minh_anh';" "1" "search baseline unread_conv(u_minh_anh)"

  "$CTL" click-target --run-id "$run_id" search-box
  "$CTL" type --run-id "$run_id" "ma hoa"
  "$CTL" screenshot --run-id "$run_id" --out "$out_dir/results.png"

  "$CTL" click-target --run-id "$run_id" search-result-2

  wait_sql_eq "$run_id" "SELECT count FROM unread_conv WHERE userId='u_minh_anh';" "0" "search cleared unread_conv(u_minh_anh)"

  "$CTL" screenshot --run-id "$run_id" --out "$out_dir/after.png"
  finish_gui_run "$run_id"
}

verify_todo_management() {
  echo "=== [4/5] Xvfb recipe: todo-management ==="
  local run_id="ci-todo-management-$$"
  local out_dir="$PROOF_DIR/todo-management"

  start_gui_run "$run_id" "$out_dir"
  "$CTL" click-target --run-id "$run_id" tab-todo
  "$CTL" screenshot --run-id "$run_id" --out "$out_dir/before.png"

  wait_sql_eq "$run_id" "SELECT done FROM todo WHERE id='todo_2';" "0" "todo baseline todo_2.done"

  "$CTL" click-target --run-id "$run_id" todo-checkbox-1

  wait_sql_eq "$run_id" "SELECT done FROM todo WHERE id='todo_2';" "1" "todo updated todo_2.done"

  "$CTL" screenshot --run-id "$run_id" --out "$out_dir/after.png"
  finish_gui_run "$run_id"
}

verify_theme_and_lang() {
  echo "=== [5/5] Xvfb recipe: theme-and-lang ==="
  local run_id="ci-theme-and-lang-$$"
  local out_dir="$PROOF_DIR/theme-and-lang"

  start_gui_run "$run_id" "$out_dir"
  "$CTL" screenshot --run-id "$run_id" --out "$out_dir/light-vi.png"

  "$CTL" click-target --run-id "$run_id" theme-toggle
  "$CTL" click-target --run-id "$run_id" lang-toggle

  local settings_json=""
  local ok=0
  local i
  for ((i = 1; i <= 25; i++)); do
    settings_json="$(sql_scalar "$run_id" "SELECT value FROM meta WHERE key='app_settings_v1';" || true)"
    if [[ "$settings_json" == *'"theme":"Dark"'* ]] && [[ "$settings_json" == *'"language":"English"'* ]]; then
      ok=1
      break
    fi
    sleep 0.1
  done

  if [ "$ok" -ne 1 ]; then
    echo "FAIL theme-and-lang meta.app_settings_v1 mismatch: '${settings_json}'" >&2
    exit 1
  fi

  python3 - "$settings_json" <<'PY'
import json
import sys

data = json.loads(sys.argv[1])
assert data.get("theme") == "Dark", f"expected theme=Dark, got {data.get('theme')!r}"
assert data.get("language") == "English", f"expected language=English, got {data.get('language')!r}"
print("OK   theme-and-lang meta.app_settings_v1: theme=Dark language=English")
PY

  "$CTL" screenshot --run-id "$run_id" --out "$out_dir/dark-en.png"
  "$CTL" click-target --run-id "$run_id" settings-btn
  "$CTL" screenshot --run-id "$run_id" --out "$out_dir/settings-dark-en.png"
  finish_gui_run "$run_id"
}

main() {
  parse_args "$@"

  require_cmd python3
  require_cmd file
  require_cmd Xvfb
  require_cmd xdotool
  require_cmd import
  require_cmd sqlite3

  if [ ! -x "$CTL" ]; then
    echo "ERROR: control-zalo-rust helper missing or not executable at $CTL" >&2
    exit 1
  fi
  if [ ! -x "$BIN_PATH" ]; then
    echo "ERROR: zalo-rust binary missing or not executable at $BIN_PATH (run cargo build --release first)" >&2
    exit 1
  fi
  if [ -z "$PROOF_DIR" ] || [ "$PROOF_DIR" = "/" ]; then
    echo "ERROR: invalid PROOF_DIR '$PROOF_DIR'" >&2
    exit 1
  fi

  rm -rf "$PROOF_DIR"
  mkdir -p \
    "$PROOF_DIR/cli" \
    "$PROOF_DIR/send-message" \
    "$PROOF_DIR/search-conversations" \
    "$PROOF_DIR/todo-management" \
    "$PROOF_DIR/theme-and-lang"

  verify_cli_modes
  verify_send_message
  verify_search_conversations
  verify_todo_management
  verify_theme_and_lang

  echo "PASS: All CLI and Xvfb E2E verification recipes succeeded. Proof saved to $PROOF_DIR"
}

main "$@"
