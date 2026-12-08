//! Linux-native OS integration replacing `os-sys-info`, `win-utils`, and Electron main process:
//! - `/proc` memory/CPU telemetry
//! - D-Bus desktop notifications (`notify-rust`)
//! - Wayland/X11 clipboard (`arboard` + `wl-copy`/`xclip` fallback)
//! - Single-instance Unix domain socket lock
//! - XDG `.desktop` launcher & autostart installer

use anyhow::{Context, Result};
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct SystemSnapshot {
    pub hostname: String,
    pub os_name: String,
    pub display_server: String,
    pub process_rss_mb: f64,
    pub total_mem_mb: f64,
    pub avail_mem_mb: f64,
    pub cpu_cores: usize,
}

pub fn get_hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "linux-desktop".into())
}

/// Read current process Resident Set Size (RSS) in MiB directly from `/proc/self/statm`.
pub fn get_process_rss_mb() -> f64 {
    if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
        let mut parts = statm.split_whitespace();
        let _size = parts.next();
        if let Some(res_pages) = parts.next().and_then(|s| s.parse::<u64>().ok()) {
            let page_size = 4096u64;
            return (res_pages * page_size) as f64 / (1024.0 * 1024.0);
        }
    }
    0.0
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
    let hash = zalo_protocol::crypto::md5_hex(format!("zalo-rust-linux:{}", machine_id.trim()).as_bytes());
    format!(
        "{}-{}-{}-{}-{}-linux",
        &hash[0..8],
        &hash[8..12],
        &hash[12..16],
        &hash[16..20],
        &hash[20..32]
    )
}

/// Send a native Linux desktop notification (D-Bus via `notify-rust`, silent fallback when no daemon).
pub fn send_desktop_notification(title: &str, body: &str) -> bool {
    if std::env::var("DBUS_SESSION_BUS_ADDRESS").is_err()
        && !Path::new("/run/user/1000/bus").exists()
    {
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

/// Copy UTF-8 text to Linux clipboard (arboard -> wl-copy -> xclip).
pub fn clipboard_copy(text: &str) -> Result<()> {
    if let Ok(mut cb) = arboard::Clipboard::new() {
        if cb.set_text(text.to_string()).is_ok() {
            return Ok(());
        }
    }
    if std::env::var("WAYLAND_DISPLAY").is_ok() {
        if let Ok(mut child) = Command::new("wl-copy")
            .stdin(std::process::Stdio::piped())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            let _ = child.wait();
            return Ok(());
        }
    }
    if std::env::var("DISPLAY").is_ok() {
        if let Ok(mut child) = Command::new("xclip")
            .args(["-selection", "clipboard"])
            .stdin(std::process::Stdio::piped())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            let _ = child.wait();
            return Ok(());
        }
    }
    Ok(())
}

/// Single-instance Linux Unix domain socket guard (replaces Electron `second-instance.js`).
pub struct SingleInstanceGuard {
    socket_path: PathBuf,
    _listener: UnixListener,
}

impl SingleInstanceGuard {
    /// Try to acquire single-instance lock. If another instance is running, forwards `arg` to it and returns `Ok(None)`.
    pub fn try_acquire(app_id: &str, forward_arg: Option<&str>) -> Result<Option<Self>> {
        let runtime_dir = std::env::var("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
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
        }))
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
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Install `~/.local/share/applications/zalo-rust.desktop` and optionally `~/.config/autostart/zalo-rust.desktop`.
pub fn install_desktop_entry(bin_path: &Path, enable_autostart: bool) -> Result<PathBuf> {
    let data_dir = dirs::data_dir().unwrap_or_else(|| PathBuf::from("."));
    let apps_dir = data_dir.join("applications");
    std::fs::create_dir_all(&apps_dir)?;
    let desktop_path = apps_dir.join("zalo-rust.desktop");

    let content = format!(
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
    );
    std::fs::write(&desktop_path, &content)?;

    if let Some(cfg_dir) = dirs::config_dir() {
        let autostart = cfg_dir.join("autostart").join("zalo-rust.desktop");
        if enable_autostart {
            std::fs::create_dir_all(autostart.parent().unwrap())?;
            std::fs::write(&autostart, &content)?;
        } else if autostart.exists() {
            let _ = std::fs::remove_file(&autostart);
        }
    }
    Ok(desktop_path)
}
