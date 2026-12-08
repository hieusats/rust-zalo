#!/usr/bin/env bash
set -euo pipefail

# Verify Signal Protocol v3 X3DH + Double Ratchet TLA+ model using TLC (tla2tools v1.7.4).
# Idempotent: downloads tla2tools.jar atomically into cache if absent, verifies SHA-256
# on every invocation (including cached/preinstalled jars), and runs TLC in a clean temp dir.

readonly EXPECTED_SHA256="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
readonly TLA_VERSION="1.7.4"
readonly TLA_URL="https://github.com/tlaplus/tlaplus/releases/download/v${TLA_VERSION}/tla2tools.jar"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
SPEC_DIR="$REPO_ROOT/.agents/skills/verify-e2ee-ratchet/spec"
SPEC_TLA="$SPEC_DIR/E2eeRatchet.tla"
SPEC_CFG="$SPEC_DIR/E2eeRatchet.cfg"
CACHE_DIR="${TLA_CACHE_DIR:-$HOME/.cache/zalo-tla}"
MISE_JAR="$HOME/.local/share/mise/installs/http-tla2tools/${TLA_VERSION}/tla2tools.jar"

RESOLVED_JAR=""
TMP_WORK=""
TMP_JAR=""

cleanup() {
  if [ -n "$TMP_WORK" ] && [ -d "$TMP_WORK" ]; then
    rm -rf "$TMP_WORK"
  fi
  if [ -n "$TMP_JAR" ] && [ -f "$TMP_JAR" ]; then
    rm -f "$TMP_JAR"
  fi
}
trap cleanup EXIT

require_cmd() {
  local cmd="$1"
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command '$cmd' is not installed or not on PATH" >&2
    exit 1
  fi
}

verify_sha256() {
  local file="$1"
  local actual
  actual="$(sha256sum "$file" | awk '{print $1}')"
  if [ "$actual" != "$EXPECTED_SHA256" ]; then
    echo "ERROR: SHA-256 mismatch for $file" >&2
    echo "  expected: $EXPECTED_SHA256" >&2
    echo "  actual:   $actual" >&2
    exit 1
  fi
}

resolve_jar() {
  if [ -n "${TLA2TOOLS:-}" ]; then
    if [ ! -f "$TLA2TOOLS" ]; then
      echo "ERROR: TLA2TOOLS points to missing file: $TLA2TOOLS" >&2
      exit 1
    fi
    verify_sha256 "$TLA2TOOLS"
    RESOLVED_JAR="$TLA2TOOLS"
    return 0
  fi

  if [ -f "$MISE_JAR" ]; then
    verify_sha256 "$MISE_JAR"
    RESOLVED_JAR="$MISE_JAR"
    return 0
  fi

  local cached_jar="$CACHE_DIR/tla2tools.jar"
  if [ -f "$cached_jar" ]; then
    verify_sha256 "$cached_jar"
    RESOLVED_JAR="$cached_jar"
    return 0
  fi

  require_cmd curl
  mkdir -p "$CACHE_DIR"
  TMP_JAR="$CACHE_DIR/tla2tools.jar.tmp.$$"
  echo "Downloading tla2tools.jar v${TLA_VERSION} to ${cached_jar}..." >&2
  curl -fsSL --retry 3 --retry-delay 2 -o "$TMP_JAR" "$TLA_URL"
  verify_sha256 "$TMP_JAR"
  mv -f "$TMP_JAR" "$cached_jar"
  TMP_JAR=""
  RESOLVED_JAR="$cached_jar"
}

main() {
  require_cmd java
  require_cmd sha256sum

  if [ ! -f "$SPEC_TLA" ] || [ ! -f "$SPEC_CFG" ]; then
    echo "ERROR: TLA+ spec or config missing under $SPEC_DIR" >&2
    exit 1
  fi

  resolve_jar
  echo "Using verified tla2tools.jar: $RESOLVED_JAR (sha256=$EXPECTED_SHA256)"

  TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/zalo-tla-check.XXXXXX")"
  local tmp_meta="$TMP_WORK/states"
  local out_log="$TMP_WORK/tlc.out"
  mkdir -p "$tmp_meta"

  # Omit -deadlock so TLC enforces deadlock freedom (NoDeadlock) alongside all invariants.
  (
    cd "$TMP_WORK"
    java -XX:+UseParallelGC -cp "$RESOLVED_JAR" tlc2.TLC \
      -workers 1 \
      -metadir "$tmp_meta" \
      -config "$SPEC_CFG" \
      "$SPEC_TLA"
  ) | tee "$out_log"

  if ! grep -Fq "Model checking completed. No error has been found." "$out_log"; then
    echo "ERROR: TLC did not report 'Model checking completed. No error has been found.'" >&2
    exit 1
  fi

  echo "PASS: TLA+ formal E2EE verification succeeded."
}

main "$@"
