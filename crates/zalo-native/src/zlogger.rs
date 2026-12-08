//! Linux-native Rust replacement for Zalo's `logger` native module (`nativelibs/logger`).
//! Provides thread-safe rotating file logging (`log.log` -> `old.log` at 1 MiB)
//! across 15 named diagnostic channels with `debug` / `info` / `warn` / `error` levels.

use anyhow::{Context, Result};
use chrono::Local;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Default rotation threshold matching Zalo PC `nativelibs/logger/index.js` (`const maxSize = 1024 * 1024`).
pub const DEFAULT_MAX_LOG_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn tag(self) -> &'static str {
        match self {
            LogLevel::Debug => "DEBUG",
            LogLevel::Info => "INFO ",
            LogLevel::Warn => "WARN ",
            LogLevel::Error => "ERROR",
        }
    }
}

/// 15 named diagnostic channels replacing Zalo PC's 15 named logger instances.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LogChannel {
    Core,
    Net,
    Socket,
    E2EE,
    Storage,
    UI,
    Auth,
    Media,
    Call,
    Ocr,
    File,
    Sync,
    Crypto,
    Native,
    Perf,
}

impl LogChannel {
    pub const ALL: [LogChannel; 15] = [
        LogChannel::Core,
        LogChannel::Net,
        LogChannel::Socket,
        LogChannel::E2EE,
        LogChannel::Storage,
        LogChannel::UI,
        LogChannel::Auth,
        LogChannel::Media,
        LogChannel::Call,
        LogChannel::Ocr,
        LogChannel::File,
        LogChannel::Sync,
        LogChannel::Crypto,
        LogChannel::Native,
        LogChannel::Perf,
    ];

    pub fn name(self) -> &'static str {
        match self {
            LogChannel::Core => "Core",
            LogChannel::Net => "Net",
            LogChannel::Socket => "Socket",
            LogChannel::E2EE => "E2EE",
            LogChannel::Storage => "Storage",
            LogChannel::UI => "UI",
            LogChannel::Auth => "Auth",
            LogChannel::Media => "Media",
            LogChannel::Call => "Call",
            LogChannel::Ocr => "Ocr",
            LogChannel::File => "File",
            LogChannel::Sync => "Sync",
            LogChannel::Crypto => "Crypto",
            LogChannel::Native => "Native",
            LogChannel::Perf => "Perf",
        }
    }
}

struct LoggerInner {
    log_path: PathBuf,
    old_path: PathBuf,
    max_bytes: u64,
    current_bytes: u64,
    file: Option<File>,
    enabled: bool,
    min_level: LogLevel,
    disabled_channels: HashSet<LogChannel>,
    rotations: u64,
}

impl LoggerInner {
    fn open_stream(&mut self) -> Result<()> {
        if self.file.is_some() {
            return Ok(());
        }
        if let Some(parent) = self.log_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)
            .with_context(|| format!("open log file {}", self.log_path.display()))?;
        self.current_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
        self.file = Some(file);
        Ok(())
    }

    fn rotate(&mut self) -> Result<bool> {
        if let Some(mut f) = self.file.take() {
            let _ = f.flush();
        }
        if !self.log_path.exists() {
            self.current_bytes = 0;
            return Ok(false);
        }
        if self.old_path.exists() {
            let _ = std::fs::remove_file(&self.old_path);
        }
        std::fs::rename(&self.log_path, &self.old_path).with_context(|| {
            format!(
                "rotate {} -> {}",
                self.log_path.display(),
                self.old_path.display()
            )
        })?;
        self.current_bytes = 0;
        self.rotations += 1;
        self.open_stream()?;
        Ok(true)
    }

    fn write_entry(&mut self, level: LogLevel, channel: LogChannel, message: &str) -> Result<()> {
        if !self.enabled || level < self.min_level || self.disabled_channels.contains(&channel) {
            return Ok(());
        }
        self.open_stream()?;

        let ts = Local::now().format("%d/%m/%Y-%H:%M:%S");
        let line = format!("[{ts}] {} : {}: {}\n", level.tag(), channel.name(), message);
        let line_bytes = line.as_bytes();

        if self.current_bytes > 0 && self.current_bytes + (line_bytes.len() as u64) > self.max_bytes
        {
            self.rotate()?;
        }

        if let Some(f) = &mut self.file {
            f.write_all(line_bytes)?;
            f.flush()?;
            self.current_bytes = self.current_bytes.saturating_add(line_bytes.len() as u64);
        }
        Ok(())
    }
}

/// Thread-safe rotating file logger (`log.log` -> `old.log` at 1 MiB).
pub struct ZaloFileLogger {
    inner: Mutex<LoggerInner>,
}

impl ZaloFileLogger {
    /// Create a rotating logger in `log_dir` with Zalo's standard 1 MiB rotation threshold.
    pub fn new(log_dir: impl AsRef<Path>) -> Result<Self> {
        Self::with_max_bytes(log_dir, DEFAULT_MAX_LOG_BYTES)
    }

    /// Create a rotating logger in `log_dir` with a custom rotation threshold in bytes.
    pub fn with_max_bytes(log_dir: impl AsRef<Path>, max_bytes: u64) -> Result<Self> {
        let dir = log_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("create log dir {}", dir.display()))?;
        let log_path = dir.join("log.log");
        let old_path = dir.join("old.log");
        let mut inner = LoggerInner {
            log_path,
            old_path,
            max_bytes: max_bytes.max(128),
            current_bytes: 0,
            file: None,
            enabled: true,
            min_level: LogLevel::Debug,
            disabled_channels: HashSet::new(),
            rotations: 0,
        };
        inner.open_stream()?;
        Ok(Self {
            inner: Mutex::new(inner),
        })
    }

    /// Resolve default Linux log directory (`$XDG_DATA_HOME/zalo-rust/logs` or `~/.local/share/zalo-rust/logs`).
    pub fn default_linux_log_dir() -> PathBuf {
        dirs::data_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("zalo-rust")
            .join("logs")
    }

    pub fn log_path(&self) -> PathBuf {
        self.inner.lock().log_path.clone()
    }

    pub fn old_log_path(&self) -> PathBuf {
        self.inner.lock().old_path.clone()
    }

    pub fn current_size_bytes(&self) -> u64 {
        self.inner.lock().current_bytes
    }

    pub fn rotation_count(&self) -> u64 {
        self.inner.lock().rotations
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.inner.lock().enabled = enabled;
    }

    pub fn set_min_level(&self, level: LogLevel) {
        self.inner.lock().min_level = level;
    }

    pub fn set_channel_enabled(&self, channel: LogChannel, enabled: bool) {
        let mut inner = self.inner.lock();
        if enabled {
            inner.disabled_channels.remove(&channel);
        } else {
            inner.disabled_channels.insert(channel);
        }
    }

    pub fn rotate_now(&self) -> Result<bool> {
        self.inner.lock().rotate()
    }

    pub fn log(&self, level: LogLevel, channel: LogChannel, message: &str) -> Result<()> {
        self.inner.lock().write_entry(level, channel, message)
    }

    pub fn debug(&self, channel: LogChannel, message: &str) -> Result<()> {
        self.log(LogLevel::Debug, channel, message)
    }

    pub fn info(&self, channel: LogChannel, message: &str) -> Result<()> {
        self.log(LogLevel::Info, channel, message)
    }

    pub fn warn(&self, channel: LogChannel, message: &str) -> Result<()> {
        self.log(LogLevel::Warn, channel, message)
    }

    pub fn error(&self, channel: LogChannel, message: &str) -> Result<()> {
        self.log(LogLevel::Error, channel, message)
    }

    /// Obtain a lightweight channel-bound handle (`logger.channel(LogChannel::E2EE).info(...)`).
    pub fn channel(&self, channel: LogChannel) -> ChannelLogger<'_> {
        ChannelLogger {
            logger: self,
            channel,
        }
    }
}

pub struct ChannelLogger<'a> {
    logger: &'a ZaloFileLogger,
    channel: LogChannel,
}

impl<'a> ChannelLogger<'a> {
    pub fn debug(&self, message: &str) -> Result<()> {
        self.logger.debug(self.channel, message)
    }

    pub fn info(&self, message: &str) -> Result<()> {
        self.logger.info(self.channel, message)
    }

    pub fn warn(&self, message: &str) -> Result<()> {
        self.logger.warn(self.channel, message)
    }

    pub fn error(&self, message: &str) -> Result<()> {
        self.logger.error(self.channel, message)
    }
}
