//! Linux-native OS integration replacing `os-sys-info`, `win-utils`, and Electron main process:
//! - `/proc` memory/CPU & multi-PID process telemetry (using real kernel page size via `sysconf`)
//! - D-Bus desktop notifications (`notify-rust` with `$XDG_RUNTIME_DIR/bus` check)
//! - Non-hanging Wayland/X11 clipboard copy & paste (`wl-copy`/`wl-paste`, `xclip`, `arboard`)
//! - Single-instance Unix domain socket lock
//! - XDG `.desktop` launcher & `~/.config/autostart` toggle

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::ffi::CStr;
use std::io::{Read, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemSnapshot {
    pub hostname: String,
    pub os_name: String,
    pub display_server: String,
    pub process_rss_mb: f64,
    pub total_mem_mb: f64,
    pub avail_mem_mb: f64,
    pub cpu_cores: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessSample {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub state: char,
    pub utime_ticks: u64,
    pub stime_ticks: u64,
    pub rss_bytes: u64,
    pub vsize_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessSnapshotError {
    pub pid: u32,
    pub op: String,
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessSnapshot {
    pub samples: Vec<ProcessSample>,
    pub errors: Vec<ProcessSnapshotError>,
}

/// Query real kernel memory page size via `libc::sysconf(libc::_SC_PAGESIZE)`.
pub fn system_page_size() -> u64 {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 {
        ps as u64
    } else {
        4096
    }
}

pub fn get_hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "linux-desktop".into())
}

/// Read current process Resident Set Size (RSS) in MiB directly from `/proc/self/statm`
/// using the real kernel page size from `sysconf(_SC_PAGESIZE)`.
pub fn get_process_rss_mb() -> f64 {
    if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
        let mut parts = statm.split_whitespace();
        let _size = parts.next();
        if let Some(res_pages) = parts.next().and_then(|s| s.parse::<u64>().ok()) {
            let page_size = system_page_size();
            return (res_pages.saturating_mul(page_size)) as f64 / (1024.0 * 1024.0);
        }
    }
    0.0
}

/// Collect per-PID process statistics from `/proc/<pid>/stat` and `/proc/<pid>/statm`
/// (replaces Zalo's `os-sys-info.getProcessSnapshot(pids)`).
pub fn get_process_snapshot(pids: &[u32]) -> ProcessSnapshot {
    let page_size = system_page_size();
    let mut samples = Vec::new();
    let mut errors = Vec::new();

    for &pid in pids {
        let stat_path = format!("/proc/{pid}/stat");
        let stat_raw = match std::fs::read_to_string(&stat_path) {
            Ok(s) => s,
            Err(e) => {
                let code = match e.kind() {
                    std::io::ErrorKind::NotFound => "ENOENT",
                    std::io::ErrorKind::PermissionDenied => "EACCES",
                    _ => "EIO",
                };
                errors.push(ProcessSnapshotError {
                    pid,
                    op: "read_stat".into(),
                    code: code.into(),
                });
                continue;
            }
        };

        let Some(open_paren) = stat_raw.find('(') else {
            errors.push(ProcessSnapshotError {
                pid,
                op: "parse_stat".into(),
                code: "EINVAL".into(),
            });
            continue;
        };
        let Some(close_paren) = stat_raw.rfind(')') else {
            errors.push(ProcessSnapshotError {
                pid,
                op: "parse_stat".into(),
                code: "EINVAL".into(),
            });
            continue;
        };
        if close_paren <= open_paren || close_paren + 2 > stat_raw.len() {
            errors.push(ProcessSnapshotError {
                pid,
                op: "parse_stat".into(),
                code: "EINVAL".into(),
            });
            continue;
        }

        let comm = stat_raw[open_paren + 1..close_paren].to_string();
        let fields: Vec<&str> = stat_raw[close_paren + 2..].split_whitespace().collect();
        // After ") ", field indices are:
        // [0] state (field 3), [1] ppid (field 4), [11] utime (field 14), [12] stime (field 15),
        // [20] vsize (field 23, bytes), [21] rss (field 24, pages)
        if fields.len() < 22 {
            errors.push(ProcessSnapshotError {
                pid,
                op: "parse_stat".into(),
                code: "EINVAL".into(),
            });
            continue;
        }

        let state = fields[0].chars().next().unwrap_or('?');
        let ppid = fields[1].parse::<u32>().unwrap_or(0);
        let utime_ticks = fields[11].parse::<u64>().unwrap_or(0);
        let stime_ticks = fields[12].parse::<u64>().unwrap_or(0);
        let mut vsize_bytes = fields[20].parse::<u64>().unwrap_or(0);
        let mut rss_bytes = fields[21]
            .parse::<i64>()
            .unwrap_or(0)
            .max(0) as u64
            * page_size;

        if let Ok(statm) = std::fs::read_to_string(format!("/proc/{pid}/statm")) {
            let mut mp = statm.split_whitespace();
            if let Some(sz_pages) = mp.next().and_then(|s| s.parse::<u64>().ok()) {
                if vsize_bytes == 0 {
                    vsize_bytes = sz_pages.saturating_mul(page_size);
                }
            }
            if let Some(res_pages) = mp.next().and_then(|s| s.parse::<u64>().ok()) {
                rss_bytes = res_pages.saturating_mul(page_size);
            }
        }

        samples.push(ProcessSample {
            pid,
            ppid,
            comm,
            state,
            utime_ticks,
            stime_ticks,
            rss_bytes,
            vsize_bytes,
        });
    }

    ProcessSnapshot { samples, errors }
}

/// Return OS architecture string (replaces `os-sys-info.getOsArchitecture()`).
pub fn get_os_architecture() -> String {
    std::env::consts::ARCH.to_string()
}

/// Return kernel hardware machine identifier from `libc::uname` (replaces `os-sys-info.getOsMachine()`).
pub fn get_os_machine() -> String {
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::uname(&mut uts) };
    if rc == 0 {
        let s = unsafe { CStr::from_ptr(uts.machine.as_ptr()) }
            .to_string_lossy()
            .trim()
            .to_string();
        if !s.is_empty() {
            return s;
        }
    }
    std::env::consts::ARCH.to_string()
}

pub fn get_system_snapshot() -> SystemSnapshot {
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
        for line in meminfo.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                total_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                avail_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
            }
        }
    }

    let os_name = std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("PRETTY_NAME="))
                .map(|l| l.trim_start_matches("PRETTY_NAME=").trim_matches('"').to_string())
        })
        .unwrap_or_else(|| "Linux".into());

    let display_server = if std::env::var("WAYLAND_DISPLAY").is_ok() {
        "Wayland".into()
    } else if std::env::var("DISPLAY").is_ok() {
        "X11".into()
    } else {
        "Headless".into()
    };

    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);

    SystemSnapshot {
        hostname: get_hostname(),
        os_name,
        display_server,
        process_rss_mb: get_process_rss_mb(),
        total_mem_mb: total_kb as f64 / 1024.0,
        avail_mem_mb: avail_kb as f64 / 1024.0,
        cpu_cores,
    }
}

/// Deterministic machine-scoped Zalo client IMEI for Linux (`/etc/machine-id` + hostname).
pub fn generate_linux_imei() -> String {
    let machine_id = std::fs::read_to_string("/etc/machine-id")
        .unwrap_or_else(|_| get_hostname());
    let hash =
        zalo_protocol::crypto::md5_hex(format!("zalo-rust-linux:{}", machine_id.trim()).as_bytes());
    format!(
        "{}-{}-{}-{}-{}-linux",
        &hash[0..8],
        &hash[8..12],
        &hash[12..16],
        &hash[16..20],
        &hash[20..32]
    )
}

fn has_session_dbus() -> bool {
    if std::env::var("DBUS_SESSION_BUS_ADDRESS")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
    {
        return true;
    }
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
        if !runtime_dir.trim().is_empty() && Path::new(&runtime_dir).join("bus").exists() {
            return true;
        }
    }
    false
}

/// Send a native Linux desktop notification (D-Bus via `notify-rust`, checking `$XDG_RUNTIME_DIR/bus`).
pub fn send_desktop_notification(title: &str, body: &str) -> bool {
    if !has_session_dbus() {
        return false;
    }
    notify_rust::Notification::new()
        .appname("Zalo Rust")
        .summary(title)
        .body(body)
        .timeout(notify_rust::Timeout::Milliseconds(4500))
        .show()
        .is_ok()
}

/// Copy UTF-8 text to Linux clipboard without hanging:
/// - Wayland: spawns `wl-copy` (forks cleanly in background)
/// - X11: spawns `xclip -selection clipboard -in` and closes stdin WITHOUT `.wait()`
/// - Fallback: `arboard`
/// Returns `Err(...)` if every clipboard backend fails.
pub fn clipboard_copy(text: &str) -> Result<()> {
    let mut errors: Vec<String> = Vec::new();

    if std::env::var("WAYLAND_DISPLAY").is_ok() {
        match Command::new("wl-copy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(mut child) => {
                if let Some(mut stdin) = child.stdin.take() {
                    if let Err(e) = stdin.write_all(text.as_bytes()) {
                        errors.push(format!("wl-copy write failed: {e}"));
                    } else {
                        drop(stdin);
                        // wl-copy forks a background daemon and exits quickly.
                        let _ = child.try_wait();
                        return Ok(());
                    }
                }
            }
            Err(e) => errors.push(format!("wl-copy spawn failed: {e}")),
        }
    }

    if std::env::var("DISPLAY").is_ok() {
        match Command::new("xclip")
            .args(["-selection", "clipboard", "-in"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(mut child) => {
                if let Some(mut stdin) = child.stdin.take() {
                    if let Err(e) = stdin.write_all(text.as_bytes()) {
                        errors.push(format!("xclip write failed: {e}"));
                    } else {
                        // Drop stdin so xclip receives EOF and forks/serves selection in background
                        // WITHOUT blocking the caller in `.wait()`.
                        drop(stdin);
                        return Ok(());
                    }
                }
            }
            Err(e) => errors.push(format!("xclip spawn failed: {e}")),
        }
    }

    match arboard::Clipboard::new() {
        Ok(mut cb) => match cb.set_text(text.to_string()) {
            Ok(()) => return Ok(()),
            Err(e) => errors.push(format!("arboard set_text failed: {e}")),
        },
        Err(e) => errors.push(format!("arboard init failed: {e}")),
    }

    bail!(
        "clipboard_copy failed across all Linux backends: {}",
        errors.join("; ")
    )
}

/// Paste UTF-8 text from Linux clipboard (`wl-paste` -> `xclip -selection clipboard -out` -> `arboard`).
pub fn clipboard_paste() -> Result<String> {
    let mut errors: Vec<String> = Vec::new();

    if std::env::var("WAYLAND_DISPLAY").is_ok() {
        match Command::new("wl-paste").arg("--no-newline").output() {
            Ok(out) if out.status.success() => {
                return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
            }
            Ok(out) => errors.push(format!(
                "wl-paste exited {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )),
            Err(e) => errors.push(format!("wl-paste failed: {e}")),
        }
    }

    if std::env::var("DISPLAY").is_ok() {
        match Command::new("xclip")
            .args(["-selection", "clipboard", "-out"])
            .output()
        {
            Ok(out) if out.status.success() => {
                return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
            }
            Ok(out) => errors.push(format!(
                "xclip -out exited {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )),
            Err(e) => errors.push(format!("xclip -out failed: {e}")),
        }
    }

    match arboard::Clipboard::new() {
        Ok(mut cb) => match cb.get_text() {
            Ok(s) => return Ok(s),
            Err(e) => errors.push(format!("arboard get_text failed: {e}")),
        },
        Err(e) => errors.push(format!("arboard init failed: {e}")),
    }

    bail!(
        "clipboard_paste failed across all Linux backends: {}",
        errors.join("; ")
    )
}

/// Single-instance Linux Unix domain socket guard (replaces Electron `second-instance.js`).
pub struct SingleInstanceGuard {
    socket_path: PathBuf,
    _listener: UnixListener,
    shutdown: Arc<AtomicBool>,
    listener_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl SingleInstanceGuard {
    /// Try to acquire single-instance lock. If another instance is running, forwards `arg` to it and returns `Ok(None)`.
    pub fn try_acquire(app_id: &str, forward_arg: Option<&str>) -> Result<Option<Self>> {
        let runtime_dir = std::env::var("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        Self::try_acquire_in(&runtime_dir, app_id, forward_arg)
    }

    pub fn try_acquire_in(
        runtime_dir: &Path,
        app_id: &str,
        forward_arg: Option<&str>,
    ) -> Result<Option<Self>> {
        let socket_path = runtime_dir.join(format!("{app_id}.sock"));

        if socket_path.exists() {
            if let Ok(mut stream) = UnixStream::connect(&socket_path) {
                let msg = forward_arg.unwrap_or("FOCUS");
                let _ = stream.write_all(msg.as_bytes());
                return Ok(None);
            }
            // Stale socket file from a crashed process -> clean up
            let _ = std::fs::remove_file(&socket_path);
        }

        let listener = UnixListener::bind(&socket_path)
            .with_context(|| format!("bind single-instance socket {}", socket_path.display()))?;
        listener.set_nonblocking(true)?;
        Ok(Some(Self {
            socket_path,
            _listener: listener,
            shutdown: Arc::new(AtomicBool::new(false)),
            listener_thread: Mutex::new(None),
        }))
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn start_listener(&self, on_command: impl Fn(String) + Send + 'static) -> Result<()> {
        let mut slot = self
            .listener_thread
            .lock()
            .map_err(|_| anyhow::anyhow!("single-instance listener lock poisoned"))?;
        if slot.is_some() {
            return Ok(());
        }
        let listener = self
            ._listener
            .try_clone()
            .context("clone single-instance UnixListener")?;
        listener
            .set_nonblocking(false)
            .context("switch single-instance UnixListener to blocking mode")?;
        let shutdown = Arc::clone(&self.shutdown);
        let handle = std::thread::Builder::new()
            .name("zalo-ipc".into())
            .spawn(move || loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let mut cmd = String::new();
                        let _ = stream.read_to_string(&mut cmd);
                        if !cmd.is_empty() && !shutdown.load(Ordering::Acquire) {
                            on_command(cmd);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    }
                    Err(_) => {
                        if shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                }
            })
            .context("spawn zalo-ipc listener thread")?;
        *slot = Some(handle);
        Ok(())
    }

    pub fn poll_incoming_command(&self) -> Option<String> {
        if let Ok((mut stream, _)) = self._listener.accept() {
            let mut s = String::new();
            let _ = stream.read_to_string(&mut s);
            if !s.is_empty() {
                return Some(s);
            }
        }
        None
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let handle = self
            .listener_thread
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        if let Some(handle) = handle {
            if UnixStream::connect(&self.socket_path).is_err() {
                unsafe {
                    libc::shutdown(self._listener.as_raw_fd(), libc::SHUT_RDWR);
                }
            }
            let _ = std::fs::remove_file(&self.socket_path);
            let _ = handle.join();
        } else {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

fn desktop_entry_content(bin_path: &Path) -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Zalo Rust\n\
         Comment=High-performance native Linux Zalo PC 26.11.12 client in Rust\n\
         Exec={} %u\n\
         Icon=zalo-rust\n\
         Terminal=false\n\
         Categories=Network;InstantMessaging;Chat;\n\
         MimeType=x-scheme-handler/zalo;\n\
         StartupWMClass=zalo-rust\n",
        bin_path.display()
    )
}

/// Immediately write or remove `~/.config/autostart/zalo-rust.desktop` when Settings autostart toggles.
pub fn set_autostart_enabled(enabled: bool) -> Result<PathBuf> {
    let cfg_dir = dirs::config_dir()
        .ok_or_else(|| anyhow::anyhow!("cannot resolve XDG config directory"))?;
    let bin_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("zalo-rust"));
    set_autostart_enabled_in(&cfg_dir, &bin_path, enabled)
}

/// Testable helper for `set_autostart_enabled` rooted at a custom `config_dir`.
pub fn set_autostart_enabled_in(
    config_dir: &Path,
    bin_path: &Path,
    enabled: bool,
) -> Result<PathBuf> {
    let autostart = config_dir.join("autostart").join("zalo-rust.desktop");
    if enabled {
        if let Some(parent) = autostart.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&autostart, desktop_entry_content(bin_path))?;
    } else if autostart.exists() {
        std::fs::remove_file(&autostart)?;
    }
    Ok(autostart)
}

/// Install `~/.local/share/applications/zalo-rust.desktop` and optionally `~/.config/autostart/zalo-rust.desktop`.
pub fn install_desktop_entry(bin_path: &Path, enable_autostart: bool) -> Result<PathBuf> {
    let data_dir = dirs::data_dir().unwrap_or_else(|| PathBuf::from("."));
    let apps_dir = data_dir.join("applications");
    std::fs::create_dir_all(&apps_dir)?;
    let desktop_path = apps_dir.join("zalo-rust.desktop");
    std::fs::write(&desktop_path, desktop_entry_content(bin_path))?;

    if let Some(cfg_dir) = dirs::config_dir() {
        let _ = set_autostart_enabled_in(&cfg_dir, bin_path, enable_autostart);
    }
    Ok(desktop_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn test_single_instance_event_driven_listener_delivers_command_promptly() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "zalo_ipc_listener_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create temp runtime dir");

        let guard = SingleInstanceGuard::try_acquire_in(&tmp_dir, "zalo-ipc-test", None)
            .expect("acquire single-instance guard")
            .expect("first instance must acquire lock");

        let (tx, rx) = mpsc::channel::<String>();
        guard
            .start_listener(move |cmd| {
                let _ = tx.send(cmd);
            })
            .expect("start_listener must succeed");

        let mut client =
            UnixStream::connect(guard.socket_path()).expect("connect second client stream");
        client
            .write_all(b"zalo://open/test")
            .expect("write deep link command");
        drop(client);

        let received = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("event-driven listener must invoke callback promptly without polling");
        assert_eq!(received, "zalo://open/test");

        drop(guard);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
