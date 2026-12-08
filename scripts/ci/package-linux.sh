#!/usr/bin/env bash
set -euo pipefail

# Build and self-verify Linux x86_64 release artifacts (.tar.gz, optional .deb, SHA256SUMS.txt).
# Idempotent: stages inside a clean temp directory, installs outputs atomically into --dist,
# verifies SHA-256 checksums, extracts the tarball, and executes the packaged binary's --benchmark.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

BIN_PATH="$REPO_ROOT/target/release/zalo-rust"
DIST_DIR="$REPO_ROOT/dist"
VERSION_OVERRIDE=""
REQUIRE_DEB=0
STAGE_DIR=""

usage() {
  cat <<'EOF'
Usage: package-linux.sh [options]

Options:
  --bin PATH       Path to release zalo-rust binary (default: ./target/release/zalo-rust)
  --dist DIR       Output directory for packaged artifacts (default: ./dist)
  --version VER    Override package version (leading 'v' is stripped; default: Cargo.toml workspace version)
  --require-deb    Fail if dpkg-deb is not installed (recommended on Ubuntu CI)
  -h, --help       Show this help message
EOF
}

cleanup() {
  if [ -n "$STAGE_DIR" ] && [ -d "$STAGE_DIR" ]; then
    rm -rf "$STAGE_DIR"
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

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --bin)
        BIN_PATH="$2"
        shift 2
        ;;
      --dist)
        DIST_DIR="$2"
        shift 2
        ;;
      --version)
        VERSION_OVERRIDE="$2"
        shift 2
        ;;
      --require-deb)
        REQUIRE_DEB=1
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

read_workspace_version() {
  awk '
    /^\[workspace\.package\]/ { in_ws=1; next }
    /^\[/ { in_ws=0 }
    in_ws && /^[[:space:]]*version[[:space:]]*=/ {
      sub(/^[^"]*"/, "")
      sub(/".*$/, "")
      print
      exit
    }
  ' "$REPO_ROOT/Cargo.toml"
}

write_desktop_entry() {
  local exec_cmd="$1"
  local dest="$2"
  cat >"$dest" <<EOF
[Desktop Entry]
Type=Application
Name=Zalo Rust
Comment=High-performance native Linux Zalo PC 26.11.12 client in Rust
Exec=${exec_cmd} %u
Icon=zalo-rust
Terminal=false
Categories=Network;InstantMessaging;Chat;
MimeType=x-scheme-handler/zalo;
StartupWMClass=zalo-rust
EOF
  chmod 0644 "$dest"
}

write_install_script() {
  local dest="$1"
  cat >"$dest" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

PREFIX="${PREFIX:-$HOME/.local}"
while [ $# -gt 0 ]; do
  case "$1" in
    --prefix)
      PREFIX="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: ./install.sh [--prefix DIR] (default: \$HOME/.local)"
      exit 0
      ;;
    *)
      echo "ERROR: unknown option '$1'" >&2
      exit 1
      ;;
  esac
done

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="$PREFIX/bin"
APPS_DIR="$PREFIX/share/applications"

mkdir -p "$BIN_DIR" "$APPS_DIR"
install -m 0755 "$SRC_DIR/zalo-rust" "$BIN_DIR/zalo-rust"
sed "s|^Exec=.*|Exec=${BIN_DIR}/zalo-rust %u|" "$SRC_DIR/zalo-rust.desktop" >"$APPS_DIR/zalo-rust.desktop"
chmod 0644 "$APPS_DIR/zalo-rust.desktop"

echo "Installed binary:        $BIN_DIR/zalo-rust"
echo "Installed desktop entry: $APPS_DIR/zalo-rust.desktop"
EOF
  chmod 0755 "$dest"
}

main() {
  parse_args "$@"

  require_cmd tar
  require_cmd sha256sum
  require_cmd python3

  if [ ! -x "$BIN_PATH" ]; then
    echo "ERROR: release binary missing or not executable at $BIN_PATH" >&2
    exit 1
  fi

  local version="$VERSION_OVERRIDE"
  if [ -z "$version" ]; then
    version="$(read_workspace_version)"
  fi
  version="${version#v}"
  if [ -z "$version" ] || ! [[ "$version" =~ ^[0-9][0-9A-Za-z.+~-]*$ ]]; then
    echo "ERROR: invalid resolved version '${version}'" >&2
    exit 1
  fi

  STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/zalo-package.XXXXXX")"
  local out_stage="$STAGE_DIR/out"
  mkdir -p "$out_stage" "$DIST_DIR"

  local pkg_root="zalo-rust-${version}-linux-x86_64"
  local tarball_name="${pkg_root}.tar.gz"
  local tarball_dir="$STAGE_DIR/tarball/$pkg_root"
  mkdir -p "$tarball_dir"

  install -m 0755 "$BIN_PATH" "$tarball_dir/zalo-rust"
  write_desktop_entry "zalo-rust" "$tarball_dir/zalo-rust.desktop"
  install -m 0644 "$REPO_ROOT/README.md" "$tarball_dir/README.md"
  write_install_script "$tarball_dir/install.sh"

  tar -C "$STAGE_DIR/tarball" -czf "$out_stage/$tarball_name" "$pkg_root"
  echo "Built tarball: $tarball_name"

  local artifacts=("$tarball_name")
  local deb_name="zalo-rust_${version}_amd64.deb"
  local built_deb=0

  if command -v dpkg-deb >/dev/null 2>&1; then
    local deb_root="$STAGE_DIR/deb"
    mkdir -p "$deb_root/DEBIAN" "$deb_root/usr/bin" "$deb_root/usr/share/applications"
    chmod 0755 "$deb_root/DEBIAN"

    install -m 0755 "$BIN_PATH" "$deb_root/usr/bin/zalo-rust"
    write_desktop_entry "/usr/bin/zalo-rust" "$deb_root/usr/share/applications/zalo-rust.desktop"

    local installed_size_kb
    installed_size_kb="$(du -sk "$deb_root/usr" | awk '{print $1}')"

    cat >"$deb_root/DEBIAN/control" <<EOF
Package: zalo-rust
Version: ${version}
Architecture: amd64
Maintainer: hieusats
Section: net
Priority: optional
Installed-Size: ${installed_size_kb}
Depends: libc6, libfontconfig1, libwayland-client0, libx11-6, libx11-xcb1, libxcursor1, libxi6, libxkbcommon0, libxkbcommon-x11-0
Recommends: ffmpeg, tesseract-ocr, libjxl-tools
Description: Native Linux Rust port of Zalo PC 26.11.12 (CPUI)
 High-performance native Linux desktop client for Zalo PC 26.11.12
 written in pure Rust with CPU-rendered CPUI, Signal E2EE, and SQLite FTS5.
EOF
    chmod 0644 "$deb_root/DEBIAN/control"

    dpkg-deb --root-owner-group --build "$deb_root" "$out_stage/$deb_name"
    artifacts+=("$deb_name")
    built_deb=1
    echo "Built Debian package: $deb_name"
  elif [ "$REQUIRE_DEB" -eq 1 ]; then
    echo "ERROR: --require-deb was set, but dpkg-deb is not installed" >&2
    exit 1
  else
    echo "INFO: dpkg-deb not installed on this host; skipping .deb package (pass --require-deb to enforce)."
  fi

  local artifact
  for artifact in "${artifacts[@]}"; do
    mv -f "$out_stage/$artifact" "$DIST_DIR/$artifact"
  done
  if [ "$built_deb" -eq 0 ] && [ -f "$DIST_DIR/$deb_name" ]; then
    rm -f "$DIST_DIR/$deb_name"
  fi

  (
    cd "$DIST_DIR"
    sha256sum "${artifacts[@]}" >"SHA256SUMS.txt.tmp.$$"
    mv -f "SHA256SUMS.txt.tmp.$$" "SHA256SUMS.txt"
    sha256sum -c "SHA256SUMS.txt"
  )

  local verify_dir="$STAGE_DIR/verify-tarball"
  mkdir -p "$verify_dir"
  tar -xzf "$DIST_DIR/$tarball_name" -C "$verify_dir"

  local extracted_root="$verify_dir/$pkg_root"
  local req
  for req in zalo-rust zalo-rust.desktop README.md install.sh; do
    if [ ! -e "$extracted_root/$req" ]; then
      echo "ERROR: extracted tarball missing expected entry '$req'" >&2
      exit 1
    fi
  done
  bash -n "$extracted_root/install.sh"

  local bench_out="$STAGE_DIR/tarball-benchmark.json"
  "$extracted_root/zalo-rust" --benchmark >"$bench_out"
  python3 - "$bench_out" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)

tables = data.get("sqlite_89_tables_verified")
assert tables == 89, f"expected sqlite_89_tables_verified == 89, got {tables!r}"
print(f"OK   packaged tarball binary --benchmark: sqlite_89_tables_verified={tables}")
PY

  if [ "$built_deb" -eq 1 ]; then
    dpkg-deb --info "$DIST_DIR/$deb_name"
    local deb_contents
    deb_contents="$(dpkg-deb --contents "$DIST_DIR/$deb_name")"
    printf '%s\n' "$deb_contents"
    if ! printf '%s\n' "$deb_contents" | grep -Fq "./usr/bin/zalo-rust"; then
      echo "ERROR: .deb missing ./usr/bin/zalo-rust" >&2
      exit 1
    fi
    if ! printf '%s\n' "$deb_contents" | grep -Fq "./usr/share/applications/zalo-rust.desktop"; then
      echo "ERROR: .deb missing ./usr/share/applications/zalo-rust.desktop" >&2
      exit 1
    fi
    echo "OK   verified Debian package metadata and contents"
  fi

  echo "PASS: Linux release packaging and verification succeeded in $DIST_DIR"
}

main "$@"
