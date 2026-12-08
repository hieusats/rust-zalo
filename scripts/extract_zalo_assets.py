#!/usr/bin/env python3
"""Deterministic extractor for authentic Zalo PC 26.11.12 i18n & emoji datasets.

Reads recovered Zalo PC 26.11.12 assets from `recovered-src/pc-dist` and emits
compact, byte-for-byte deterministic gzipped JSON archives into
`crates/zalo-native/assets/`:
  - lang-vi.json.gz    (6,475 Vietnamese strings)
  - lang-en.json.gz    (6,475 English strings)
  - emoji-data.json.gz (1,636 Zalo emoji shortcodes: /-*, ASCII emoticons, :name:)
  - sg_emo.json.gz     (3,813 VI/EN keyword -> emoji suggestion lists)
"""

from __future__ import annotations

import argparse
import glob
import gzip
import io
import json
import os
import sys
from pathlib import Path


DEFAULT_RECOVERED_ROOT = Path("/home/hieusats/dev/zalo-re/recovered-src/pc-dist")
DEFAULT_OUT_DIR = Path(__file__).resolve().parent.parent / "crates" / "zalo-native" / "assets"


def parse_webpack_json_parse(path: Path) -> dict[str, str]:
    raw = path.read_text(encoding="utf-8")
    marker = "JSON.parse('"
    start = raw.find(marker)
    if start < 0:
        raise ValueError(f"JSON.parse(' marker not found in {path}")
    start += len(marker)
    end = raw.rfind("')")
    if end < 0 or end <= start:
        raise ValueError(f"closing ') marker not found in {path}")

    chunk = raw[start:end]
    out: list[str] = []
    i = 0
    n = len(chunk)
    while i < n:
        ch = chunk[i]
        if ch == "\\" and i + 1 < n:
            nxt = chunk[i + 1]
            if nxt == "'":
                out.append("'")
            elif nxt == "\\":
                out.append("\\")
            else:
                out.append("\\")
                out.append(nxt)
            i += 2
        else:
            out.append(ch)
            i += 1

    parsed = json.loads("".join(out))
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected JSON object in {path}, got {type(parsed).__name__}")
    return {str(k): str(v) for k, v in parsed.items()}


def parse_recovered_json_object(path: Path) -> dict:
    """Parse a JSON object, tolerating the 1-byte ASAR extraction offset if present."""
    raw = path.read_bytes()
    stripped = raw.strip()
    try:
        obj = json.loads(stripped.decode("utf-8"))
        if isinstance(obj, dict):
            return obj
    except (UnicodeDecodeError, json.JSONDecodeError):
        pass

    # Recovered ASAR dumps occasionally drop the leading `{` and leave one trailing byte after `}`.
    last_brace = raw.rfind(b"}")
    if last_brace < 0:
        raise ValueError(f"No closing '}}' found in {path}")
    candidate = raw[: last_brace + 1]
    if not candidate.lstrip().startswith(b"{"):
        candidate = b"{" + candidate
    obj = json.loads(candidate.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError(f"Expected JSON object in {path}, got {type(obj).__name__}")
    return obj


def write_deterministic_gz_json(out_path: Path, data: object) -> tuple[int, int]:
    payload = json.dumps(
        data,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    buf = io.BytesIO()
    with gzip.GzipFile(
        filename="",
        mode="wb",
        fileobj=buf,
        compresslevel=9,
        mtime=0,
    ) as gz:
        gz.write(payload)

    compressed = buf.getvalue()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(compressed)
    return len(payload), len(compressed)


def find_single_glob(directory: Path, pattern: str) -> Path:
    matches = sorted(glob.glob(str(directory / pattern)))
    if not matches:
        raise FileNotFoundError(f"No file matching {pattern} in {directory}")
    return Path(matches[0])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--recovered-root",
        type=Path,
        default=DEFAULT_RECOVERED_ROOT,
        help="Path to recovered Zalo PC pc-dist directory",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_DIR,
        help="Output directory for compact .json.gz assets",
    )
    args = parser.parse_args(argv)

    lazy_dir = args.recovered_root / "lazy"
    emoji_dir = args.recovered_root / "emoji"

    lang_vi_src = find_single_glob(lazy_dir, "lang-vi.*.js")
    lang_en_src = find_single_glob(lazy_dir, "lang-en.*.js")
    emoji_data_src = emoji_dir / "emoji-data.json"
    sg_emo_src = emoji_dir / "sg_emo.json"

    lang_vi = parse_webpack_json_parse(lang_vi_src)
    lang_en = parse_webpack_json_parse(lang_en_src)
    emoji_data_raw = parse_recovered_json_object(emoji_data_src)
    emoji_data = {str(k): str(v) for k, v in emoji_data_raw.items()}
    sg_emo_raw = parse_recovered_json_object(sg_emo_src)
    sg_emo = {
        str(k): [str(item) for item in v]
        for k, v in sg_emo_raw.items()
        if isinstance(v, list)
    }

    outputs = [
        ("lang-vi.json.gz", lang_vi, len(lang_vi)),
        ("lang-en.json.gz", lang_en, len(lang_en)),
        ("emoji-data.json.gz", emoji_data, len(emoji_data)),
        ("sg_emo.json.gz", sg_emo, len(sg_emo)),
    ]

    total_raw = 0
    total_gz = 0
    for filename, payload, count in outputs:
        out_path = args.out_dir / filename
        raw_sz, gz_sz = write_deterministic_gz_json(out_path, payload)
        total_raw += raw_sz
        total_gz += gz_sz
        print(f"{filename:20s} entries={count:5d} raw={raw_sz:7d}B gz={gz_sz:6d}B -> {out_path}")

    print(f"TOTAL                raw={total_raw:7d}B gz={total_gz:6d}B ({total_gz / 1024.0:.1f} KiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
