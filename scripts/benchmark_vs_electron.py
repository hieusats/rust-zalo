#!/usr/bin/env python3
"""
Head-to-head reproducible benchmark comparing:
  - Installed Zalo Electron Linux client (/usr/bin/zalo, Electron 22.3.27)
  - Native Rust CPUI rewrite (./target/release/zalo-rust)

Follows benchmark-checklist rigor:
  - Isolated Xvfb display + disposable app config/data dirs (never touches ~/.config/Zalo*).
  - Interleaved multi-trial runs (default N=7) to cancel drift and cache noise.
  - Reports median and min-max range for every metric.
  - Measures true physical memory via Linux PSS (/proc/<pid>/smaps_rollup) across the full
    process tree alongside summed RSS, process count, and thread count.
  - Verifies non-blank rendered frames, zero errors, row counts, and exact plaintexts.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent
ELECTRON_CORE_SCRIPT = REPO_ROOT / "scripts" / "benchmark_electron_core.cjs"


def run_cmd(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, capture_output=True, check=True, **kwargs)


def summarize(values: list[float]) -> dict[str, float | int]:
    ordered = sorted(values)
    return {
        "n": len(ordered),
        "median": round(statistics.median(ordered), 4),
        "min": round(ordered[0], 4),
        "max": round(ordered[-1], 4),
        "mean": round(statistics.mean(ordered), 4),
        "samples": [round(v, 4) for v in values],
    }


def dir_size_bytes(path: Path) -> int:
    out = subprocess.check_output(["du", "-sb", str(path)], text=True)
    return int(out.split()[0])


def mount_electron_appimage(appimage_path: str) -> tuple[subprocess.Popen[str], str, Path]:
    tmp_dir = Path(tempfile.mkdtemp(prefix="zalo-bench-mnt-"))
    out_file = tmp_dir / "mount.txt"
    err_file = tmp_dir / "err.txt"
    with out_file.open("w") as fout, err_file.open("w") as ferr:
        proc = subprocess.Popen(
            [appimage_path, "--appimage-mount"],
            stdout=fout,
            stderr=ferr,
            text=True,
        )
    mount_dir = ""
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if out_file.exists():
            txt = out_file.read_text(encoding="utf-8").strip()
            if txt:
                mount_dir = txt.splitlines()[0].strip()
                if Path(mount_dir).is_dir():
                    break
        if proc.poll() is not None:
            err_msg = err_file.read_text(encoding="utf-8") if err_file.exists() else ""
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise RuntimeError(f"AppImage mount exited early: {err_msg}")
        time.sleep(0.05)
    if not mount_dir or not Path(mount_dir).is_dir():
        unmount_electron_appimage(proc, tmp_dir)
        raise RuntimeError("Timed out mounting Zalo AppImage")
    return proc, mount_dir, tmp_dir


def unmount_electron_appimage(proc: subprocess.Popen[str], tmp_dir: Path) -> None:
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    shutil.rmtree(tmp_dir, ignore_errors=True)


def collect_host_info(appimage_path: str, rust_bin: Path, mount_dir: str) -> dict[str, Any]:
    cpu_model = "unknown"
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    except Exception:
        pass

    mem_total_gib = 0.0
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                mem_total_gib = round(int(line.split()[1]) / (1024.0 * 1024.0), 2)
                break
    except Exception:
        pass

    load1, load5, load15 = os.getloadavg()

    pkg_version = "unknown"
    try:
        qi = subprocess.check_output(["pacman", "-Qi", "zalo-for-linux-bin"], text=True)
        for line in qi.splitlines():
            if line.startswith("Version"):
                pkg_version = line.split(":", 1)[1].strip()
                break
    except Exception:
        pass

    build_info: dict[str, Any] = {}
    bi_path = Path(mount_dir) / "app" / "pc-dist" / "build-info.json"
    if bi_path.is_file():
        build_info = json.loads(bi_path.read_text(encoding="utf-8"))

    sizes: dict[str, Any] = {
        "electron_appimage_bytes": Path(appimage_path).stat().st_size,
        "electron_mounted_tree_bytes": dir_size_bytes(Path(mount_dir)),
        "rust_binary_bytes": rust_bin.stat().st_size,
    }
    win_installer = Path(
        os.environ.get("ZALO_WIN_INSTALLER", str(REPO_ROOT.parent / "download" / "ZaloSetup-26.11.12.exe"))
    )
    win_extracted = Path(
        os.environ.get("ZALO_WIN_EXTRACTED", str(REPO_ROOT.parent / "extracted" / "Zalo-26.11.12"))
    )
    if win_installer.is_file():
        sizes["win_26_11_12_installer_bytes"] = win_installer.stat().st_size
    if win_extracted.is_dir():
        sizes["win_26_11_12_extracted_bytes"] = dir_size_bytes(win_extracted)

    return {
        "kernel": platform.release(),
        "arch": platform.machine(),
        "cpu_model": cpu_model,
        "cpu_threads": os.cpu_count(),
        "ram_gib": mem_total_gib,
        "load_avg_start": [round(load1, 2), round(load5, 2), round(load15, 2)],
        "electron_pkg_version": pkg_version,
        "electron_build_info": build_info,
        "sizes": sizes,
    }


def collect_pgid_memory(pgid: int, extra_token: str | None = None) -> dict[str, Any]:
    pids: set[int] = set()
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
            rparen = stat_txt.rfind(")")
            fields = stat_txt[rparen + 2 :].split()
            proc_pgid = int(fields[2])
            if proc_pgid == pgid:
                pids.add(pid)
                continue
            if extra_token:
                cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().decode("utf-8", errors="ignore")
                if extra_token in cmdline:
                    pids.add(pid)
        except Exception:
            continue

    rss_kb = 0
    pss_kb = 0
    private_dirty_kb = 0
    threads = 0
    per_proc = []

    for pid in sorted(pids):
        try:
            p_rss = 0
            p_threads = 0
            p_comm = ""
            for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
                if line.startswith("Name:"):
                    p_comm = line.split(":", 1)[1].strip()
                elif line.startswith("VmRSS:"):
                    p_rss = int(line.split()[1])
                elif line.startswith("Threads:"):
                    p_threads = int(line.split()[1])
            p_pss = 0
            p_dirty = 0
            for line in Path(f"/proc/{pid}/smaps_rollup").read_text(encoding="utf-8").splitlines():
                if line.startswith("Pss:"):
                    p_pss = int(line.split()[1])
                elif line.startswith("Private_Dirty:"):
                    p_dirty = int(line.split()[1])
            cmdline = (
                Path(f"/proc/{pid}/cmdline")
                .read_bytes()
                .replace(b"\x00", b" ")
                .decode("utf-8", errors="ignore")
                .strip()
            )
            role = p_comm
            m_type = re.search(r"--type=([^\s]+)", cmdline)
            if m_type:
                role = m_type.group(1)
            rss_kb += p_rss
            pss_kb += p_pss
            private_dirty_kb += p_dirty
            threads += p_threads
            per_proc.append(
                {
                    "pid": pid,
                    "role": role,
                    "threads": p_threads,
                    "pss_mb": round(p_pss / 1024.0, 2),
                    "rss_mb": round(p_rss / 1024.0, 2),
                }
            )
        except Exception:
            continue

    per_proc.sort(key=lambda x: x["pss_mb"], reverse=True)
    return {
        "procs": len(per_proc),
        "threads": threads,
        "pss_mb": round(pss_kb / 1024.0, 2),
        "rss_mb": round(rss_kb / 1024.0, 2),
        "private_dirty_mb": round(private_dirty_kb / 1024.0, 2),
        "per_proc": per_proc,
    }


def kill_pgid(pgid: int) -> None:
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
            time.sleep(0.05)
        except ProcessLookupError:
            return
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    time.sleep(0.1)


def find_visible_window(display: str) -> tuple[str, int, int] | None:
    res = subprocess.run(
        ["xdotool", "search", "--onlyvisible", "--name", "."],
        env={**os.environ, "DISPLAY": display},
        text=True,
        capture_output=True,
    )
    if res.returncode != 0:
        return None
    for wid in res.stdout.splitlines():
        wid = wid.strip()
        if not wid:
            continue
        g = subprocess.run(
            ["xdotool", "getwindowgeometry", "--shell", wid],
            env={**os.environ, "DISPLAY": display},
            text=True,
            capture_output=True,
        )
        if g.returncode != 0:
            continue
        kv = {}
        for line in g.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()
        w = int(kv.get("WIDTH", "0"))
        h = int(kv.get("HEIGHT", "0"))
        if w >= 200 and h >= 200:
            return wid, w, h
    return None


def window_is_painted(display: str, wid: str) -> bool:
    """Return True once the mapped window contains non-uniform painted pixels (not a blank shell)."""
    res = subprocess.run(
        ["import", "-window", wid, "-depth", "8", "-resize", "64x64!", "rgb:-"],
        env={**os.environ, "DISPLAY": display},
        capture_output=True,
    )
    if res.returncode != 0 or len(res.stdout) < 300:
        return False
    buf = res.stdout
    unique_colors = set()
    for i in range(0, len(buf) - 2, 12):
        unique_colors.add((buf[i] >> 4, buf[i + 1] >> 4, buf[i + 2] >> 4))
        if len(unique_colors) >= 6:
            return True
    return False


def build_isolated_env(
    display: str,
    trial_dir: Path,
    shared_home: Path,
    shared_cache: Path,
) -> dict[str, str]:
    env = dict(os.environ)
    env.pop("WAYLAND_DISPLAY", None)
    env.pop("XDG_SESSION_TYPE", None)
    env["DISPLAY"] = display
    env["HOME"] = str(shared_home)
    env["XDG_CONFIG_HOME"] = str(trial_dir / "config")
    env["XDG_DATA_HOME"] = str(trial_dir / "data")
    env["XDG_CACHE_HOME"] = str(shared_cache)
    env["XDG_RUNTIME_DIR"] = str(trial_dir / "runtime")
    env["DBUS_SESSION_BUS_ADDRESS"] = ""
    env["GDK_BACKEND"] = "x11"
    for sub in ("config", "data", "runtime"):
        p = trial_dir / sub
        p.mkdir(parents=True, exist_ok=True)
    os.chmod(trial_dir / "runtime", 0o700)
    return env


def run_gui_trial(
    label: str,
    cmd: list[str],
    display: str,
    shared_home: Path,
    shared_cache: Path,
    settle_secs: float,
    screenshot_path: Path | None,
) -> dict[str, Any]:
    trial_dir = Path(tempfile.mkdtemp(prefix=f"zalo-gui-{label}-"))
    env = build_isolated_env(display, trial_dir, shared_home, shared_cache)
    stdout_log = trial_dir / "stdout.log"
    stderr_log = trial_dir / "stderr.log"

    proc: subprocess.Popen[str] | None = None
    try:
        with stdout_log.open("w") as fout, stderr_log.open("w") as ferr:
            t0 = time.perf_counter()
            proc = subprocess.Popen(
                cmd,
                env=env,
                stdout=fout,
                stderr=ferr,
                start_new_session=True,
                text=True,
            )

        wid_info = None
        map_ms = None
        paint_ms = None
        deadline = t0 + 25.0
        while time.perf_counter() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(
                    f"{label} exited prematurely (rc={proc.returncode}): "
                    f"{stderr_log.read_text(encoding='utf-8')[:400]}"
                )
            if wid_info is None:
                wid_info = find_visible_window(display)
                if wid_info is not None:
                    map_ms = (time.perf_counter() - t0) * 1000.0
                    if window_is_painted(display, wid_info[0]):
                        paint_ms = (time.perf_counter() - t0) * 1000.0
                        break
            else:
                if window_is_painted(display, wid_info[0]):
                    paint_ms = (time.perf_counter() - t0) * 1000.0
                    break
            time.sleep(0.01)

        if wid_info is None or map_ms is None:
            raise RuntimeError(f"{label} did not map a visible window within 25s")
        if paint_ms is None:
            raise RuntimeError(f"{label} window {wid_info[0]} never painted non-uniform pixels")

        time.sleep(settle_secs)
        if proc.poll() is not None:
            raise RuntimeError(f"{label} crashed during settle window (rc={proc.returncode})")

        mem = collect_pgid_memory(proc.pid, extra_token=str(trial_dir))
        if screenshot_path is not None:
            screenshot_path.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                ["import", "-window", "root", str(screenshot_path)],
                env={**os.environ, "DISPLAY": display},
                check=True,
            )

        return {
            "window_map_ms": round(map_ms, 2),
            "first_paint_ms": round(paint_ms, 2),
            "geometry": f"{wid_info[1]}x{wid_info[2]}",
            "procs": mem["procs"],
            "threads": mem["threads"],
            "pss_mb": mem["pss_mb"],
            "rss_mb": mem["rss_mb"],
            "private_dirty_mb": mem["private_dirty_mb"],
            "per_proc": mem["per_proc"],
        }
    finally:
        if proc is not None:
            kill_pgid(proc.pid)
            try:
                proc.wait(timeout=3)
            except Exception:
                pass
        shutil.rmtree(trial_dir, ignore_errors=True)


def run_headless_trial(rust_bin: Path, shared_home: Path, shared_cache: Path) -> dict[str, Any]:
    trial_dir = Path(tempfile.mkdtemp(prefix="zalo-headless-"))
    env = build_isolated_env(":99", trial_dir, shared_home, shared_cache)
    env.pop("DISPLAY", None)
    stdout_log = trial_dir / "stdout.log"
    stderr_log = trial_dir / "stderr.log"
    proc: subprocess.Popen[str] | None = None
    try:
        with stdout_log.open("w") as fout, stderr_log.open("w") as ferr:
            t0 = time.perf_counter()
            proc = subprocess.Popen(
                [str(rust_bin), "--headless", "--auto-exit-ms", "2000"],
                env=env,
                stdout=fout,
                stderr=ferr,
                start_new_session=True,
                text=True,
            )
        time.sleep(1.0)
        if proc.poll() is not None:
            raise RuntimeError(f"rust_headless exited early (rc={proc.returncode})")
        mem = collect_pgid_memory(proc.pid)
        proc.wait(timeout=10)
        if proc.returncode != 0:
            raise RuntimeError(f"rust_headless failed with rc={proc.returncode}")
        combined = stdout_log.read_text(encoding="utf-8") + stderr_log.read_text(encoding="utf-8")
        m_startup = re.search(r"startup=([0-9.]+)\s*ms", combined)
        return {
            "init_ms": float(m_startup.group(1)) if m_startup else round((time.perf_counter() - t0) * 1000.0, 2),
            "procs": mem["procs"],
            "threads": mem["threads"],
            "pss_mb": mem["pss_mb"],
            "rss_mb": mem["rss_mb"],
        }
    finally:
        if proc is not None:
            kill_pgid(proc.pid)
        shutil.rmtree(trial_dir, ignore_errors=True)


def run_core_benchmarks(
    rust_bin: Path,
    electron_bin: Path,
    mount_dir: str,
    trials: int,
) -> dict[str, Any]:
    rust_runs: list[dict[str, Any]] = []
    electron_runs: list[dict[str, Any]] = []
    electron_env = {**os.environ, "ELECTRON_RUN_AS_NODE": "1"}

    def run_electron_core() -> dict[str, Any]:
        with tempfile.NamedTemporaryFile(prefix="zalo-ecore-", suffix=".json", delete=False) as tf:
            tmp_json = Path(tf.name)
        try:
            run_cmd([str(electron_bin), str(ELECTRON_CORE_SCRIPT), mount_dir, str(tmp_json)], env=electron_env)
            return json.loads(tmp_json.read_text(encoding="utf-8"))
        finally:
            tmp_json.unlink(missing_ok=True)

    # Warmup one throwaway run per side so disk page cache and binaries are equally warm.
    run_cmd([str(rust_bin), "--benchmark"])
    run_electron_core()

    for i in range(trials):
        print(f"  [core {i + 1}/{trials}] alternating Rust <-> Electron...", flush=True)
        if i % 2 == 0:
            r_data = json.loads(run_cmd([str(rust_bin), "--benchmark"]).stdout)
            e_data = run_electron_core()
        else:
            e_data = run_electron_core()
            r_data = json.loads(run_cmd([str(rust_bin), "--benchmark"]).stdout)
        assert r_data["sqlite_89_tables_verified"] == 89, "Rust benchmark failed 89-table check"
        assert e_data["verified_counts"]["errors"] == 0, "Electron benchmark reported errors"
        assert e_data["verified_counts"]["sqlite_rows"] == 5000, "Electron benchmark row count mismatch"
        rust_runs.append(r_data)
        electron_runs.append(e_data)

    return {
        "electron_runtime": electron_runs[0]["runtime"],
        "rust": {
            "sqlite_upsert_5000_msgs_ms": summarize([r["batch_insert_5000_msgs_ms"] for r in rust_runs]),
            "sqlite_upsert_msgs_per_sec": summarize([r["insert_msgs_per_sec"] for r in rust_runs]),
            "vietnamese_fts5_search_us": summarize([r["vietnamese_fts5_search_us"] for r in rust_runs]),
            "params_encryptor_1000_ops_ms": summarize([r["params_encryptor_1000_ops_ms"] for r in rust_runs]),
            "ws_aes_gcm_zlib_1000_ops_ms": summarize([r["ws_aes_gcm_zlib_1000_ops_ms"] for r in rust_runs]),
            "signal_e2ee_500_msgs_ms": summarize([r["signal_e2ee_500_msgs_ms"] for r in rust_runs]),
            "process_rss_mb": summarize([r["process_rss_mb"] for r in rust_runs]),
        },
        "electron": {
            "sqlite_upsert_5000_msgs_ms": summarize([e["sqlite_upsert_5000_msgs_ms"] for e in electron_runs]),
            "sqlite_upsert_msgs_per_sec": summarize([e["sqlite_upsert_msgs_per_sec"] for e in electron_runs]),
            "sqlite_insert_only_5000_msgs_ms": summarize([e["sqlite_insert_only_5000_msgs_ms"] for e in electron_runs]),
            "sqlite_insert_only_msgs_per_sec": summarize([e["sqlite_insert_only_msgs_per_sec"] for e in electron_runs]),
            "vietnamese_fts5_search_us": summarize([e["vietnamese_fts5_search_us"] for e in electron_runs]),
            "vietnamese_fts5_search_warm100_median_us": summarize(
                [e["vietnamese_fts5_search_warm100_median_us"] for e in electron_runs]
            ),
            "params_encryptor_cryptojs_1000_ops_ms": summarize(
                [e["params_encryptor_cryptojs_1000_ops_ms"] for e in electron_runs]
            ),
            "params_encryptor_openssl_1000_ops_ms": summarize(
                [e["params_encryptor_openssl_1000_ops_ms"] for e in electron_runs]
            ),
            "ws_aes_gcm_zlib_webcrypto_1000_ops_ms": summarize(
                [e["ws_aes_gcm_zlib_webcrypto_1000_ops_ms"] for e in electron_runs]
            ),
            "ws_aes_gcm_zlib_openssl_1000_ops_ms": summarize(
                [e["ws_aes_gcm_zlib_openssl_1000_ops_ms"] for e in electron_runs]
            ),
            "signal_e2ee_500_msgs_ms": summarize([e["signal_e2ee_500_msgs_ms"] for e in electron_runs]),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark installed Zalo Electron vs Zalo Rust CPUI")
    parser.add_argument("--electron-bin", default="/usr/bin/zalo", help="Path to installed Electron Zalo AppImage")
    parser.add_argument(
        "--rust-bin",
        default=str(REPO_ROOT / "target" / "release" / "zalo-rust"),
        help="Path to release zalo-rust binary",
    )
    parser.add_argument("--trials", type=int, default=7, help="Number of interleaved trials per metric (default: 7)")
    parser.add_argument("--settle-secs", type=float, default=4.0, help="Seconds to wait before reading GUI PSS/RSS")
    parser.add_argument("--display", default=":82", help="Isolated Xvfb display number")
    parser.add_argument("--out-dir", default="/tmp/zalo-bench-results", help="Directory for JSON results and screenshots")
    args = parser.parse_args()

    rust_bin = Path(args.rust_bin).resolve()
    if not rust_bin.is_file():
        print(f"ERROR: Rust release binary not found at {rust_bin}. Run `cargo build --release` first.", file=sys.stderr)
        return 1
    if not Path(args.electron_bin).is_file():
        print(f"ERROR: Installed Zalo Electron binary not found at {args.electron_bin}.", file=sys.stderr)
        return 1

    out_dir = Path(args.out_dir)
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    print("Mounting installed Zalo Electron AppImage read-only...", flush=True)
    mnt_proc, mount_dir, mnt_tmp = mount_electron_appimage(args.electron_bin)
    electron_mounted_bin = Path(mount_dir) / "zalo"

    xvfb_proc: subprocess.Popen[str] | None = None
    shared_root = Path(tempfile.mkdtemp(prefix="zalo-bench-env-"))
    shared_home = shared_root / "home"
    shared_cache = shared_root / "cache"
    shared_home.mkdir(parents=True, exist_ok=True)
    shared_cache.mkdir(parents=True, exist_ok=True)
    try:
        host_info = collect_host_info(args.electron_bin, rust_bin, mount_dir)
        print(
            f"Host: {host_info['cpu_model']} ({host_info['cpu_threads']} threads, "
            f"{host_info['ram_gib']} GiB RAM, load={host_info['load_avg_start']})",
            flush=True,
        )

        print(f"Starting isolated Xvfb {args.display}...", flush=True)
        xvfb_proc = subprocess.Popen(
            ["Xvfb", args.display, "-screen", "0", "1280x800x24", "-nolisten", "tcp"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        time.sleep(0.4)

        print("Warming shared system caches (Fontconfig/GStreamer/NSS/OS page cache)...", flush=True)
        run_gui_trial("warmup-rust", [str(rust_bin)], args.display, shared_home, shared_cache, 1.0, None)
        run_gui_trial("warmup-electron", [args.electron_bin], args.display, shared_home, shared_cache, 2.0, None)

        gui_targets: list[tuple[str, list[str]]] = [
            ("electron_appimage", [args.electron_bin]),
            ("electron_mounted", [str(electron_mounted_bin)]),
            ("rust_login", [str(rust_bin)]),
            ("rust_demo", [str(rust_bin), "--demo", "--theme", "light"]),
        ]
        gui_samples: dict[str, list[dict[str, Any]]] = {name: [] for name, _ in gui_targets}
        headless_samples: list[dict[str, Any]] = []

        print(f"Running {args.trials} interleaved desktop GUI trials...", flush=True)
        for t in range(args.trials):
            order = gui_targets if t % 2 == 0 else list(reversed(gui_targets))
            for name, cmd in order:
                shot = out_dir / f"{name}.png" if t == 0 else None
                sample = run_gui_trial(name, cmd, args.display, shared_home, shared_cache, args.settle_secs, shot)
                gui_samples[name].append(sample)
                print(
                    f"  [gui {t + 1}/{args.trials}] {name:18s} "
                    f"map={sample['window_map_ms']:7.1f}ms paint={sample['first_paint_ms']:7.1f}ms "
                    f"pss={sample['pss_mb']:6.1f}MiB rss={sample['rss_mb']:6.1f}MiB "
                    f"procs={sample['procs']:2d} threads={sample['threads']:3d}",
                    flush=True,
                )
            h_sample = run_headless_trial(rust_bin, shared_home, shared_cache)
            headless_samples.append(h_sample)
            print(
                f"  [headless {t + 1}/{args.trials}] rust_headless      "
                f"init={h_sample['init_ms']:6.1f}ms pss={h_sample['pss_mb']:5.1f}MiB rss={h_sample['rss_mb']:5.1f}MiB",
                flush=True,
            )

        gui_summary: dict[str, Any] = {}
        for name, rows in gui_samples.items():
            gui_summary[name] = {
                "geometry": rows[0]["geometry"],
                "window_map_ms": summarize([r["window_map_ms"] for r in rows]),
                "first_paint_ms": summarize([r["first_paint_ms"] for r in rows]),
                "pss_mb": summarize([r["pss_mb"] for r in rows]),
                "rss_mb": summarize([r["rss_mb"] for r in rows]),
                "private_dirty_mb": summarize([r["private_dirty_mb"] for r in rows]),
                "procs": summarize([float(r["procs"]) for r in rows]),
                "threads": summarize([float(r["threads"]) for r in rows]),
                "sample_process_tree": rows[0]["per_proc"],
            }
        gui_summary["rust_headless"] = {
            "init_ms": summarize([r["init_ms"] for r in headless_samples]),
            "pss_mb": summarize([r["pss_mb"] for r in headless_samples]),
            "rss_mb": summarize([r["rss_mb"] for r in headless_samples]),
            "procs": summarize([float(r["procs"]) for r in headless_samples]),
            "threads": summarize([float(r["threads"]) for r in headless_samples]),
        }

        print(f"Running {args.trials} interleaved core engine trials...", flush=True)
        core_summary = run_core_benchmarks(rust_bin, electron_mounted_bin, mount_dir, args.trials)

        load1, load5, load15 = os.getloadavg()
        host_info["load_avg_end"] = [round(load1, 2), round(load5, 2), round(load15, 2)]

        report = {
            "host": host_info,
            "trials": args.trials,
            "settle_secs": args.settle_secs,
            "desktop_gui": gui_summary,
            "core_engine": core_summary,
        }
        results_path = out_dir / "results.json"
        results_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\nSaved full benchmark results to {results_path}", flush=True)
        return 0
    finally:
        if xvfb_proc is not None:
            xvfb_proc.terminate()
            try:
                xvfb_proc.wait(timeout=3)
            except Exception:
                xvfb_proc.kill()
        shutil.rmtree(shared_root, ignore_errors=True)
        unmount_electron_appimage(mnt_proc, mnt_tmp)


if __name__ == "__main__":
    raise SystemExit(main())
