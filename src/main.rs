mod app;
mod chat_view;
mod doodle;
mod modals;
mod panels;
mod photo_viewer;
mod theme;

use anyhow::Result;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use clap::Parser;
use cpui::{Appearance, Context, Offscreen, Options};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::info;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{fmt, EnvFilter, Layer};

use zalo_core::ZaloEngine;
use zalo_native::os_linux::{self, SingleInstanceGuard};
use zalo_native::zlogger::{LogChannel, LogLevel, ZaloFileLogger};
use zalo_protocol::constants::window_size;
use zalo_protocol::models::{AppTheme, Language, NavTab};

/// Zalo PC 26.11.12 — High-Performance Native Linux Rewrite in Rust (CPUI CPU-Rendered)
#[derive(Parser, Debug)]
#[command(name = "zalo-rust", version = "26.11.12", about)]
struct Cli {
    /// Optional zalo:// deep link URI (e.g., zalo://conversation?phone=0901234567) from .desktop %u
    #[arg(value_name = "DEEP_LINK")]
    deep_link: Option<String>,

    /// Zalo server domain ("zalo.me" for VN, "zaloapp.com" for International)
    #[arg(long, env = "ZALO_DOMAIN")]
    domain: Option<String>,

    /// Custom local data directory (defaults to XDG data dir ~/.local/share/zalo-rust)
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Start immediately in the full interactive Demo Workspace (offline/full UI)
    #[arg(long)]
    demo: bool,

    /// Launch in compact window mode (matching Electron bootstrap.js --launch-compact-app)
    #[arg(long = "launch-compact-app")]
    compact: bool,

    /// Override initial theme ("light" or "dark")
    #[arg(long)]
    theme: Option<String>,

    /// Initial navigation tab ("chats", "contacts", "todo", "cloud", "tools")
    #[arg(long)]
    tab: Option<String>,

    /// Run comprehensive Rust performance benchmarks (SQLite 89 tables, FTS5, Crypto, E2EE) and exit
    #[arg(long)]
    benchmark: bool,

    /// Run full live + local end-to-end self-test (live Zalo handshake + QR + encrypted WS + E2EE + DB)
    #[arg(long)]
    self_test: bool,

    /// Install ~/.local/share/applications/zalo-rust.desktop Linux launcher entry and exit
    #[arg(long)]
    install_desktop: bool,

    /// Run headless sync daemon mode without opening a desktop window
    #[arg(long)]
    headless: bool,

    /// Render a single CPUI frame offscreen to a PNG file and exit (zero display server needed!)
    #[arg(long)]
    render_offscreen: Option<PathBuf>,

    /// Allow multiple instances (bypass single-instance Unix socket lock)
    #[arg(long)]
    multi_instance: bool,

    /// Automatically exit GUI cleanly after N milliseconds (useful for automated Xvfb verification)
    #[arg(long)]
    auto_exit_ms: Option<u64>,
}

struct EventMessageVisitor {
    message: Option<String>,
    fields: Vec<String>,
}

impl EventMessageVisitor {
    fn new() -> Self {
        Self {
            message: None,
            fields: Vec::new(),
        }
    }

    fn finish(self) -> String {
        match (self.message, self.fields.is_empty()) {
            (Some(msg), true) => msg,
            (Some(msg), false) => format!("{msg} {}", self.fields.join(" ")),
            (None, false) => self.fields.join(" "),
            (None, true) => String::new(),
        }
    }
}

impl tracing::field::Visit for EventMessageVisitor {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        } else {
            self.fields.push(format!("{}={value}", field.name()));
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        } else {
            self.fields.push(format!("{}={value:?}", field.name()));
        }
    }
}

struct ZaloFileTracingLayer {
    logger: Arc<ZaloFileLogger>,
}

impl ZaloFileTracingLayer {
    fn new(logger: Arc<ZaloFileLogger>) -> Self {
        Self { logger }
    }

    fn channel_for_target(target: &str) -> LogChannel {
        if target.starts_with("zalo_net::socket") {
            LogChannel::Socket
        } else if target.starts_with("zalo_net") {
            LogChannel::Net
        } else if target.starts_with("zalo_e2ee") {
            LogChannel::E2EE
        } else if target.starts_with("zalo_storage") {
            LogChannel::Storage
        } else if target.starts_with("zalo_rust") {
            LogChannel::UI
        } else {
            LogChannel::Core
        }
    }

    fn level_for(level: &tracing::Level) -> LogLevel {
        match *level {
            tracing::Level::ERROR => LogLevel::Error,
            tracing::Level::WARN => LogLevel::Warn,
            tracing::Level::INFO => LogLevel::Info,
            tracing::Level::DEBUG | tracing::Level::TRACE => LogLevel::Debug,
        }
    }
}

impl<S: tracing::Subscriber> Layer<S> for ZaloFileTracingLayer {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let meta = event.metadata();
        let mut visitor = EventMessageVisitor::new();
        event.record(&mut visitor);
        let msg = visitor.finish();
        if !msg.is_empty() {
            let _ = self.logger.log(
                Self::level_for(meta.level()),
                Self::channel_for_target(meta.target()),
                &msg,
            );
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    if cli.install_desktop || cli.benchmark || cli.self_test {
        tracing_subscriber::fmt().with_env_filter(env_filter).init();

        if cli.install_desktop {
            let exe = std::env::current_exe()?;
            let path = os_linux::install_desktop_entry(&exe, false)?;
            println!("Installed Linux desktop launcher at: {}", path.display());
            return Ok(());
        }

        if cli.benchmark {
            let report = ZaloEngine::run_benchmark_suite()?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            return Ok(());
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        return rt.block_on(run_full_self_test(
            cli.domain.as_deref().unwrap_or("zalo.me"),
        ));
    }

    let instance_guard = if !cli.multi_instance && cli.render_offscreen.is_none() {
        match SingleInstanceGuard::try_acquire("zalo-rust", cli.deep_link.as_deref())? {
            Some(g) => Some(g),
            None => {
                tracing_subscriber::fmt().with_env_filter(env_filter).init();
                info!(
                    "Another Zalo Rust instance is already running; forwarded '{}'.",
                    cli.deep_link.as_deref().unwrap_or("FOCUS")
                );
                return Ok(());
            }
        }
    } else {
        None
    };

    let data_dir = cli.data_dir.unwrap_or_else(|| {
        dirs::data_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("zalo-rust")
    });

    let file_logger = ZaloFileLogger::new(data_dir.join("logs")).ok().map(Arc::new);
    tracing_subscriber::registry()
        .with(env_filter)
        .with(fmt::layer())
        .with(file_logger.clone().map(ZaloFileTracingLayer::new))
        .init();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .max_blocking_threads(4)
        .enable_all()
        .build()?;

    if let Some(ref fl) = file_logger {
        let _ = fl.info(
            LogChannel::Core,
            &format!(
                "Zalo Rust 26.11.12 starting (data_dir={}, compact={}, demo={})",
                data_dir.display(),
                cli.compact,
                cli.demo
            ),
        );
    }

    let mut engine = ZaloEngine::initialize(data_dir, cli.domain)?;
    if let Some(t) = cli.theme.as_deref() {
        engine.settings.theme = match t.to_ascii_lowercase().as_str() {
            "dark" => AppTheme::Dark,
            _ => AppTheme::Light,
        };
    }
    if cli.demo && !engine.is_logged_in() {
        engine.enter_demo_workspace()?;
    }

    let initial_tab = match cli
        .tab
        .as_deref()
        .unwrap_or("chats")
        .to_ascii_lowercase()
        .as_str()
    {
        "contacts" => NavTab::Contacts,
        "todo" => NavTab::Todo,
        "cloud" => NavTab::Cloud,
        "tools" => NavTab::Tools,
        _ => NavTab::Chats,
    };

    if cli.headless {
        info!(
            "Zalo Rust CPUI headless daemon ready (RSS={:.1} MB, tables={}, startup={:.1} ms)",
            engine.perf.rss_mb, engine.perf.db_tables_count, engine.perf.startup_ms
        );
        rt.block_on(async {
            if let Ok(cfg) = engine.api.get_server_info().await {
                info!(
                    "Live Zalo server_time={}, encryption={}",
                    cfg.server_time, cfg.encrypt_param_enabled
                );
            }
            if let Some(ms) = cli.auto_exit_ms {
                tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
            } else {
                tokio::signal::ctrl_c().await.ok();
            }
        });
        return Ok(());
    }

    let (win_w, win_h) = if cli.compact {
        (780.0_f32, 640.0_f32)
    } else {
        (
            window_size::DEFAULT_WIDTH as f32,
            window_size::DEFAULT_HEIGHT as f32,
        )
    };

    let (light_theme, dark_theme) = theme::build_cpui_themes();
    let appearance = match engine.settings.theme {
        AppTheme::Light => Appearance::Light,
        AppTheme::Dark => Appearance::Dark,
    };

    let mut cpui_app = app::ZaloCpuiApp::new(
        engine,
        rt.handle().clone(),
        cli.compact,
        initial_tab,
        cli.auto_exit_ms,
        instance_guard,
        cli.deep_link,
        file_logger,
    );

    // Optional zero-display offscreen CPUI PNG render mode
    if let Some(out_png) = cli.render_offscreen {
        cpui_app.probe_native_sync();
        let mut target = Offscreen::new(win_w, win_h, 1.0)
            .map_err(|e| anyhow::anyhow!("CPUI offscreen init failed: {e}"))?;
        let active_theme = match appearance {
            Appearance::Dark => dark_theme,
            _ => light_theme,
        };
        let mut ctx = Context::new(active_theme);
        // Run two passes so layout + initial measurements settle cleanly
        ctx.frame(&mut target, &mut cpui_app);
        ctx.frame(&mut target, &mut cpui_app);
        let snap = target.snapshot();
        // Convert CPUI packed 0x00RRGGBB pixels into RGBA PNG
        let mut rgba = Vec::with_capacity(snap.pixels.len() * 4);
        for &px in &snap.pixels {
            rgba.push(((px >> 16) & 0xFF) as u8);
            rgba.push(((px >> 8) & 0xFF) as u8);
            rgba.push((px & 0xFF) as u8);
            rgba.push(255);
        }
        let png = zalo_native::zimage::encode_rgba_to_png(snap.width, snap.height, &rgba)?;
        std::fs::write(&out_png, png)?;
        println!(
            "Rendered CPUI offscreen PNG ({}x{}, RSS={:.1} MB) -> {}",
            snap.width,
            snap.height,
            os_linux::get_process_rss_mb(),
            out_png.display()
        );
        return Ok(());
    }

    let (min_w, min_h) = if cli.compact {
        (720.0_f32, 600.0_f32)
    } else {
        (
            window_size::DEFAULT_MIN_WIDTH as f32,
            window_size::DEFAULT_MIN_HEIGHT as f32,
        )
    };

    let options = Options::new("Zalo Rust 26.11.12 — Linux CPUI Native")
        .size(win_w, win_h)
        .min_size(min_w, min_h)
        .appearance(appearance)
        .themes(light_theme, dark_theme);

    let _rt_guard = rt.enter();
    cpui::run(options, cpui_app).map_err(|e| anyhow::anyhow!("CPUI desktop runtime error: {e}"))?;
    Ok(())
}

async fn run_full_self_test(domain: &str) -> Result<()> {
    println!("=== Zalo Rust 26.11.12 Linux Native (CPUI) Self-Test ===");

    // 1. Endpoint registry check
    let ep_count = zalo_protocol::endpoints::endpoint_count();
    println!("[1/7] Protocol Registry: {ep_count} recovered /api/* endpoints loaded");
    assert!(ep_count >= 450);

    // 2. Benchmark (89 SQLite tables + 5,000 encrypted msgs + Vietnamese FTS5 + Crypto + E2EE)
    let bench = ZaloEngine::run_benchmark_suite()?;
    println!(
        "[2/7] Storage & Perf: {} SQLite tables, {:.0} msg/s AES+FTS5 write, {:.0} µs Vietnamese FTS5 search, RSS {:.1} MB",
        bench.sqlite_89_tables_verified,
        bench.insert_msgs_per_sec,
        bench.vietnamese_fts5_search_us,
        bench.process_rss_mb
    );
    assert_eq!(bench.sqlite_89_tables_verified, 89);

    let mut alice = zalo_e2ee::E2eeEngine::new("alice_linux");
    let mut bob = zalo_e2ee::E2eeEngine::new("bob_linux");
    alice.establish_session("bob_linux", &bob.public_bundle(Some(1)))?;
    let wire_prekey =
        alice.encrypt_wire_b64("bob_linux", "Kiểm thử mã hóa đầu cuối Signal 0x03".as_bytes())?;
    let raw_prekey = B64.decode(&wire_prekey)?;
    assert_eq!(raw_prekey[0], zalo_e2ee::WIRE_TYPE_PREKEY);
    let dec1 = bob.decrypt_wire_b64("alice_linux", &wire_prekey)?;
    assert_eq!(
        String::from_utf8(dec1)?,
        "Kiểm thử mã hóa đầu cuối Signal 0x03"
    );
    let wire_signal =
        bob.encrypt_wire_b64("alice_linux", "Phản hồi Double Ratchet 0x01".as_bytes())?;
    let raw_signal = B64.decode(&wire_signal)?;
    assert_eq!(raw_signal[0], zalo_e2ee::WIRE_TYPE_SIGNAL);
    let dec2 = alice.decrypt_wire_b64("bob_linux", &wire_signal)?;
    assert_eq!(String::from_utf8(dec2)?, "Phản hồi Double Ratchet 0x01");
    assert_eq!(
        alice.safety_number_for("bob_linux"),
        bob.safety_number_for("alice_linux")
    );
    println!(
        "[3/7] Signal Protocol E2EE: X3DH + Double Ratchet + Zalo Wire 0x03/0x01 + 60-digit Safety Number OK"
    );

    // 4. Encrypted WebSocket Binary Loopback
    let (ws_url, server_task) = zalo_net::start_loopback_zalo_ws().await?;
    let (handle, mut rx) = zalo_net::spawn_socket_engine(zalo_net::SocketConfig {
        ws_urls: vec![ws_url],
        cookie_header: "zpw_sek=selftest".into(),
        domain: domain.into(),
        ping_interval_secs: 60,
        max_retries: Some(1),
    });
    let mut ws_ok = false;
    let deadline = tokio::time::sleep(std::time::Duration::from_secs(5));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => break,
            Some(ev) = rx.recv() => {
                if let zalo_protocol::models::RealtimeEvent::IncomingMessage(m) = ev {
                    if m.content.contains("AES-GCM + Zlib") {
                        ws_ok = true;
                        break;
                    }
                }
            }
        }
    }
    handle.shutdown();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), server_task).await;
    assert!(ws_ok, "encrypted WebSocket loopback failed");
    println!("[4/7] Realtime WebSocket: 4-byte LE + AES-GCM-16B-IV + Zlib loopback OK");

    // 5. Live Zalo Production Server Handshake (`getServerInfo` + `reqqr`)
    let api = zalo_net::ZaloApiClient::new(
        domain,
        os_linux::generate_linux_imei(),
        os_linux::get_hostname(),
    )?;
    let cfg = api.get_server_info().await?;
    println!(
        "[5/7] Live Zalo getServerInfo ({domain}): OK (server_time={}, encryption={})",
        cfg.server_time, cfg.encrypt_param_enabled
    );
    let qr = api.request_qr(Language::Vietnamese).await?;
    let qr_rgba = zalo_native::zimage::decode_base64_rgba(&qr.qr_png_base64)?;
    println!(
        "[6/7] Live Zalo QR Login (reqqr ParamsEncryptor AES-256-CBC): OK ({}x{} PNG, timeout={}s)",
        qr_rgba.width, qr_rgba.height, qr.timeout_secs
    );

    let i18n = zalo_native::zlang::I18nCatalog::new();
    let (vi_n, en_n) = i18n.entry_count();
    assert!(
        vi_n >= 6475 && en_n >= 6475,
        "expected >=12,950 embedded i18n strings, got vi={vi_n} en={en_n}"
    );
    let jxl_avail = zalo_native::zjxl::is_jxl_available();
    assert!(zalo_native::zjxl::is_jxl_bytes(&[0xFF, 0x0A, 0x00, 0x00]));
    let sys = os_linux::get_system_snapshot();
    let av = zalo_native::zcall::probe_linux_audio_video();
    let inv_count = zalo_native::zcall::native_module_inventory().len();
    assert_eq!(inv_count, 16);
    let offscreen = Offscreen::new(320.0, 200.0, 1.0)
        .map_err(|e| anyhow::anyhow!("CPUI offscreen probe failed: {e}"))?;
    drop(offscreen);
    println!(
        "[7/7] Native Subsystems + CPUI: OS='{}', i18n={}+{} ({} total), 16 modules={}, JXL={}, FFmpeg={}, Tesseract={} (vie={}), PipeWire={}, CPUI=OK",
        sys.os_name,
        vi_n,
        en_n,
        vi_n + en_n,
        inv_count,
        jxl_avail,
        zalo_native::mp4thumb::has_ffmpeg(),
        zalo_native::zocr::is_tesseract_available(),
        zalo_native::zocr::has_vietnamese_pack(),
        av.pipewire_active
    );

    println!("=== ALL 7/7 SELF-TESTS PASSED ===");
    Ok(())
}
