//! Full Zalo PC 26.11.12 HTTP API client with persistent cookies, ParamsEncryptor,
//! PasswordCipher, ZpwSekCipher, signkey generation, and chunked file uploads.

use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use parking_lot::RwLock;
use reqwest::cookie::Jar;
use reqwest::header::{HeaderMap, HeaderValue, ORIGIN, REFERER, USER_AGENT};
use reqwest::{Client, Url};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

use zalo_protocol::constants::{client_type, limits};
use zalo_protocol::crypto::{sign_key, ParamsEncryptor, PasswordCipher, ZpwSekCipher};
use zalo_protocol::endpoints::{ServiceDomain, ServiceEndpoints};
use zalo_protocol::models::*;

/// Result of a single HTTP long-poll round to `chk_wait_scan` or `chk_wait_cfirm`.
#[derive(Debug, Clone)]
pub enum QrPollOutcome {
    /// Server returned HTTP 408 Request Timeout (normal ~20s long-poll cycle) — caller should retry.
    Timeout408,
    /// Server returned HTTP 200 with `error_code == 0` and `data`.
    Success(Value),
    /// Server returned HTTP 200 with `error_code == -20` (multi-layer QR renewal with new QR payload).
    RenewQr(QrSession),
    /// Server returned HTTP 200 with `error_code == 18010` (user rejected login on mobile).
    Rejected { code: i64, message: String },
    /// Any other server error or unexpected HTTP status.
    Error { code: i64, message: String },
}

/// Result of waiting for the user to scan the QR code on mobile.
#[derive(Debug, Clone)]
pub enum QrScanResult {
    Scanned {
        display_name: String,
        avatar: String,
        raw: Value,
    },
    RenewQr(QrSession),
    Rejected(String),
    Expired,
    Cancelled,
}

/// Confirmed mobile QR login payload returned by `chk_wait_cfirm` (`pc-status`).
#[derive(Debug, Clone)]
pub struct QrConfirmData {
    pub uid: String,
    pub dkey: Option<String>,
    pub zpw_sek: String,
    pub display_name: Option<String>,
    pub avatar: Option<String>,
    pub phone: Option<String>,
    pub raw: Value,
}

fn json_val_to_string(v: &Value) -> String {
    if let Some(s) = v.as_str() {
        s.to_string()
    } else if let Some(n) = v.as_i64() {
        n.to_string()
    } else if let Some(n) = v.as_u64() {
        n.to_string()
    } else {
        String::new()
    }
}

fn parse_qr_session(d: &Value) -> QrSession {
    QrSession {
        token_id: d["token_id"].as_str().unwrap_or_default().to_string(),
        qr_png_base64: d["base64_qr"].as_str().unwrap_or_default().to_string(),
        chk_wait_scan: d["chk_wait_scan"].as_str().unwrap_or_default().to_string(),
        chk_wait_cfirm: d["chk_wait_cfirm"].as_str().unwrap_or_default().to_string(),
        timeout_secs: d["qr_timeout"].as_u64().unwrap_or(180),
        qr_retry: d["qr_retry"].as_u64().unwrap_or(3) as u32,
        status_text: "Đang chờ quét mã QR...".into(),
        scanned_user_name: None,
        scanned_user_avatar: None,
    }
}

#[derive(Clone)]
pub struct ZaloApiClient {
    http: Client,
    cookie_jar: Arc<Jar>,
    state: Arc<RwLock<ApiState>>,
}

struct ApiState {
    imei: String,
    computer_name: String,
    endpoints: ServiceEndpoints,
    /// Session auth cookie (`zpw_sek`) sent via `Cookie: zpw_sek=...`.
    zpw_sek: Option<String>,
    /// Base64 AES-CBC encryption key (`zpw_enk`) returned by `getLoginInfo`.
    zpw_enk: Option<String>,
    sek_cipher: Option<ZpwSekCipher>,
    uid: Option<String>,
    cookies_map: HashMap<String, String>,
    encrypt_param_enabled: bool,
}

impl ZaloApiClient {
    pub fn new(domain: &str, imei: String, computer_name: String) -> Result<Self> {
        let cookie_jar = Arc::new(Jar::default());
        let mut headers = HeaderMap::new();
        headers.insert(USER_AGENT, HeaderValue::from_static(client_type::USER_AGENT));
        let origin = format!("https://chat.{domain}");
        if let Ok(v) = HeaderValue::from_str(&origin) {
            headers.insert(ORIGIN, v);
        }
        if let Ok(v) = HeaderValue::from_str(&format!("{origin}/")) {
            headers.insert(REFERER, v);
        }

        let http = Client::builder()
            .cookie_provider(cookie_jar.clone())
            .default_headers(headers)
            .timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(8)
            .build()
            .context("build reqwest client")?;

        Ok(Self {
            http,
            cookie_jar,
            state: Arc::new(RwLock::new(ApiState {
                imei,
                computer_name,
                endpoints: ServiceEndpoints::for_domain(domain),
                zpw_sek: None,
                zpw_enk: None,
                sek_cipher: None,
                uid: None,
                cookies_map: HashMap::new(),
                encrypt_param_enabled: true,
            })),
        })
    }

    pub fn imei(&self) -> String {
        self.state.read().imei.clone()
    }

    pub fn endpoints(&self) -> ServiceEndpoints {
        self.state.read().endpoints.clone()
    }

    pub fn override_endpoints(&self, endpoints: ServiceEndpoints) {
        self.state.write().endpoints = endpoints;
    }

    /// Mirror Electron's `$zelectron.setAppCookie(zpw_sek)` (`main.js`):
    /// inject `zpw_sek` cookie across `zalo.me`, `chat.zalo.me`, `zaloapp.com`, and active auth host.
    pub fn set_app_cookie(&self, zpw_sek: &str) {
        let trimmed = zpw_sek.trim();
        if trimmed.is_empty() {
            return;
        }
        let (domain, auth_url) = {
            let mut st = self.state.write();
            st.zpw_sek = Some(trimmed.to_string());
            st.cookies_map
                .insert("zpw_sek".to_string(), trimmed.to_string());
            (st.endpoints.base_domain.clone(), st.endpoints.auth.clone())
        };

        for (base, dom) in [
            ("https://zalo.me/", "zalo.me"),
            ("https://chat.zalo.me/", "chat.zalo.me"),
            ("https://zaloapp.com/", "zaloapp.com"),
        ] {
            if let Ok(url) = Url::parse(base) {
                self.cookie_jar
                    .add_cookie_str(&format!("zpw_sek={trimmed}; Domain={dom}; Path=/"), &url);
            }
        }
        if let Ok(url) = Url::parse(&format!("https://{domain}/")) {
            self.cookie_jar
                .add_cookie_str(&format!("zpw_sek={trimmed}; Domain={domain}; Path=/"), &url);
        }
        // Also attach directly to active auth host (supports custom domains & localhost tests)
        if let Ok(url) = Url::parse(&auth_url) {
            self.cookie_jar
                .add_cookie_str(&format!("zpw_sek={trimmed}; Path=/"), &url);
        }
    }

    pub fn set_session_credentials(
        &self,
        uid: String,
        zpw_sek: String,
        zpw_enk: String,
        endpoints: Option<ServiceEndpoints>,
        cookies: Option<HashMap<String, String>>,
    ) -> Result<()> {
        let cipher_key = if !zpw_enk.trim().is_empty() {
            zpw_enk.trim()
        } else {
            zpw_sek.trim()
        };
        let cipher = if !cipher_key.is_empty() {
            ZpwSekCipher::from_base64(cipher_key).ok()
        } else {
            None
        };

        let (domain, auth_url) = {
            let mut st = self.state.write();
            st.uid = Some(uid);
            if !zpw_sek.trim().is_empty() {
                st.zpw_sek = Some(zpw_sek.clone());
            }
            if !zpw_enk.trim().is_empty() {
                st.zpw_enk = Some(zpw_enk.clone());
            }
            st.sek_cipher = cipher;
            if let Some(ep) = endpoints {
                st.endpoints = ep;
            }
            if let Some(ck) = cookies {
                for (k, v) in ck {
                    st.cookies_map.insert(k, v);
                }
            }
            if !zpw_sek.trim().is_empty() {
                st.cookies_map
                    .insert("zpw_sek".to_string(), zpw_sek.clone());
            }
            (st.endpoints.base_domain.clone(), st.endpoints.auth.clone())
        };

        if !zpw_sek.trim().is_empty() {
            self.set_app_cookie(&zpw_sek);
        }

        // Apply all remaining cookies into reqwest cookie_jar
        let ck_snapshot = self.state.read().cookies_map.clone();
        if let Ok(url) = Url::parse(&format!("https://{domain}/")) {
            for (k, v) in &ck_snapshot {
                self.cookie_jar
                    .add_cookie_str(&format!("{k}={v}; Domain={domain}; Path=/"), &url);
            }
        }
        if let Ok(url) = Url::parse(&auth_url) {
            for (k, v) in &ck_snapshot {
                self.cookie_jar
                    .add_cookie_str(&format!("{k}={v}; Path=/"), &url);
            }
        }
        Ok(())
    }

    pub fn cookie_header_for_ws(&self) -> String {
        let st = self.state.read();
        st.cookies_map
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn record_response_cookies(&self, resp: &reqwest::Response) {
        let mut st = self.state.write();
        for c in resp.cookies() {
            st.cookies_map
                .insert(c.name().to_string(), c.value().to_string());
        }
    }

    fn common_query(&self) -> String {
        format!(
            "zpw_ver={}&zpw_type={}",
            client_type::CLIENT_VERSION,
            client_type::API_TYPE_DESKTOP
        )
    }

    fn encode_sek(&self, payload: &Value) -> Result<String> {
        let st = self.state.read();
        let cipher = st
            .sek_cipher
            .as_ref()
            .ok_or_else(|| anyhow!("not authenticated: missing zpw_sek"))?;
        let s = serde_json::to_string(payload)?;
        cipher.encode_aes(&s)
    }

    fn decrypt_if_needed(&self, val: Value) -> Value {
        if val.get("error_code").and_then(|c| c.as_i64()) == Some(0) {
            if let Some(data_str) = val.get("data").and_then(|d| d.as_str()) {
                let st = self.state.read();
                if let Some(cipher) = &st.sek_cipher {
                    if let Ok(pt) = cipher.decode_aes(data_str) {
                        if let Ok(parsed) = serde_json::from_str::<Value>(&pt) {
                            // Real Zalo encrypted responses contain a full inner envelope
                            // `{ "error_code": 0, "error_message": "...", "data": ... }` — do not double-wrap!
                            if parsed.get("error_code").is_some() && parsed.get("data").is_some() {
                                return parsed;
                            }
                            return json!({
                                "error_code": 0,
                                "error_message": val.get("error_message").cloned().unwrap_or(Value::Null),
                                "data": parsed,
                            });
                        }
                    }
                }
            }
        }
        val
    }

    // =========================================================================
    // AUTHENTICATION & HANDSHAKE (LIVE ZALO PROTOCOL)
    // =========================================================================

    /// `GET /api/login/getServerInfo` (public handshake verifying protocol & server flags).
    pub async fn get_server_info(&self) -> Result<ServerConfig> {
        let (url_base, imei, comp) = {
            let st = self.state.read();
            (
                st.endpoints.url_for(ServiceDomain::Auth, "/api/login/getServerInfo"),
                st.imei.clone(),
                st.computer_name.clone(),
            )
        };
        let mut params = BTreeMap::new();
        params.insert("imei".into(), imei);
        params.insert("type".into(), client_type::API_TYPE_DESKTOP.to_string());
        params.insert("client_version".into(), client_type::CLIENT_VERSION.to_string());
        params.insert("computer_name".into(), comp);
        params.insert("sp_mtn".into(), "-1".into());
        params.insert("bkt".into(), "-1".into());
        let sk = sign_key("getserverinfo", &params);
        params.insert("signkey".into(), sk);

        let resp = self.http.get(&url_base).query(&params).send().await?;
        self.record_response_cookies(&resp);
        let body: Value = resp.json().await.context("parse getServerInfo JSON")?;
        if body["error_code"].as_i64().unwrap_or(-1) != 0 {
            bail!("getServerInfo error: {}", body["error_message"]);
        }
        let data = &body["data"];
        // Note: Zalo's production API spells it `setttings` (3 t's)
        let settings = data.get("setttings").or_else(|| data.get("settings"));
        let enc_enabled = settings
            .and_then(|s| s["authen"]["encryption"]["enable"].as_i64())
            .map(|v| v != 0)
            .unwrap_or(true);
        self.state.write().encrypt_param_enabled = enc_enabled;

        Ok(ServerConfig {
            server_time: data["server_time"].as_i64().unwrap_or(0),
            encrypt_param_enabled: enc_enabled,
            enable_password_login: settings
                .and_then(|s| s["authen"]["login_scr"]["enable_entry_login_pw"].as_i64())
                .map(|v| v != 0)
                .unwrap_or(true),
            enable_enterprise_email: settings
                .and_then(|s| s["authen"]["login_scr"]["enable_zent_login_email"].as_i64())
                .map(|v| v != 0)
                .unwrap_or(false),
            raw: body,
        })
    }

    /// `GET /api/login/reqqr` — requests a real live Zalo QR code PNG + long-poll URLs!
    pub async fn request_qr(&self, language: Language) -> Result<QrSession> {
        let (url_base, imei, comp) = {
            let st = self.state.read();
            (
                st.endpoints.url_for(ServiceDomain::Auth, "/api/login/reqqr"),
                st.imei.clone(),
                st.computer_name.clone(),
            )
        };
        let now_ms = Utc::now().timestamp_millis();
        let enc = ParamsEncryptor::new(client_type::API_TYPE_DESKTOP, &imei, now_ms)?;
        let payload = json!({
            "language": language.code(),
            "client_time": now_ms / 1000,
            "imei": imei,
            "computer_name": comp,
            "logged_uids": "",
            "self_g": 0,
            "qr_form": 0,
        });
        let q = enc.build_signed_params(
            "reqqr",
            &payload.to_string(),
            client_type::API_TYPE_DESKTOP,
            client_type::CLIENT_VERSION,
        )?;

        let resp = self.http.get(&url_base).query(&q).send().await?;
        self.record_response_cookies(&resp);
        let outer: Value = resp.json().await.context("parse reqqr outer JSON")?;
        if outer["error_code"].as_i64().unwrap_or(-1) != 0 {
            bail!("reqqr failed: {} ({})", outer["error_message"], outer["error_code"]);
        }
        let inner_str = outer["data"]
            .as_str()
            .ok_or_else(|| anyhow!("reqqr missing encrypted data"))?;
        let decrypted = enc.decrypt_response(inner_str)?;
        let inner: Value = serde_json::from_str(&decrypted).context("parse reqqr inner JSON")?;
        if inner["error_code"].as_i64().unwrap_or(-1) != 0 {
            bail!("reqqr inner error: {}", inner["error_message"]);
        }
        let d = &inner["data"];
        Ok(parse_qr_session(d))
    }

    /// Execute a single long-poll GET to `chk_wait_scan` or `chk_wait_cfirm`.
    /// Properly handles Zalo's HTTP 408 (empty body, every ~20s), `-20` (2nd QR), and `18010` (reject).
    pub async fn poll_qr_once(&self, poll_url: &str, timeout_secs: u64) -> Result<QrPollOutcome> {
        let req_timeout = Duration::from_secs(timeout_secs.clamp(5, 65));
        let resp = match self.http.get(poll_url).timeout(req_timeout).send().await {
            Ok(r) => r,
            Err(e) if e.is_timeout() => {
                debug!("QR poll client timeout after {}s — will retry", req_timeout.as_secs());
                return Ok(QrPollOutcome::Timeout408);
            }
            Err(e) => return Err(e).context("QR poll HTTP request failed"),
        };

        self.record_response_cookies(&resp);
        let status = resp.status();
        if status == reqwest::StatusCode::REQUEST_TIMEOUT {
            debug!("QR poll received HTTP 408 Request Timeout — continuing long-poll");
            return Ok(QrPollOutcome::Timeout408);
        }

        let text = resp.text().await.context("read QR poll response body")?;
        if text.trim().is_empty() {
            if status.is_success() {
                return Ok(QrPollOutcome::Timeout408);
            }
            return Ok(QrPollOutcome::Error {
                code: status.as_u16() as i64,
                message: format!("HTTP {status}"),
            });
        }

        let body: Value = serde_json::from_str(&text)
            .with_context(|| format!("parse QR poll JSON (HTTP {status}): {text}"))?;

        if !status.is_success() {
            let code = body["error_code"]
                .as_i64()
                .or_else(|| body["error"].as_i64())
                .unwrap_or(status.as_u16() as i64);
            if code == 408 {
                return Ok(QrPollOutcome::Timeout408);
            }
            let message = body["error_message_localize"]
                .as_str()
                .or_else(|| body["error_message"].as_str())
                .or_else(|| body["errorMsg"].as_str())
                .unwrap_or("QR poll failed")
                .to_string();
            return Ok(QrPollOutcome::Error { code, message });
        }

        let err_code = body["error_code"].as_i64().unwrap_or(-1);
        match err_code {
            0 => Ok(QrPollOutcome::Success(body["data"].clone())),
            -20 => Ok(QrPollOutcome::RenewQr(parse_qr_session(&body["data"]))),
            18010 => {
                let message = body["error_message_localize"]
                    .as_str()
                    .or_else(|| body["error_message"].as_str())
                    .unwrap_or("Bạn đã từ chối đăng nhập trên điện thoại.")
                    .to_string();
                Ok(QrPollOutcome::Rejected {
                    code: 18010,
                    message,
                })
            }
            408 => Ok(QrPollOutcome::Timeout408),
            other => {
                let message = body["error_message_localize"]
                    .as_str()
                    .or_else(|| body["error_message"].as_str())
                    .or_else(|| body["errorMsg"].as_str())
                    .unwrap_or("QR polling error")
                    .to_string();
                Ok(QrPollOutcome::Error {
                    code: other,
                    message,
                })
            }
        }
    }

    /// Long-poll `chk_wait_scan` or `chk_wait_cfirm` URL, retrying HTTP 408 until `timeout_secs` elapses.
    pub async fn poll_qr_status(&self, poll_url: &str, timeout_secs: u64) -> Result<Value> {
        let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(5));
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("QR poll timed out after {timeout_secs}s");
            }
            let step_timeout = remaining.as_secs().clamp(5, 35);
            match self.poll_qr_once(poll_url, step_timeout).await? {
                QrPollOutcome::Timeout408 => {
                    if Instant::now() >= deadline {
                        bail!("QR poll expired (408)");
                    }
                    continue;
                }
                QrPollOutcome::Success(data) => {
                    return Ok(json!({ "error_code": 0, "data": data }));
                }
                QrPollOutcome::RenewQr(new_qr) => {
                    return Ok(json!({ "error_code": -20, "data": new_qr }));
                }
                QrPollOutcome::Rejected { code, message } => {
                    return Ok(json!({ "error_code": code, "error_message": message }));
                }
                QrPollOutcome::Error { code, message } => {
                    return Ok(json!({ "error_code": code, "error_message": message }));
                }
            }
        }
    }

    /// Phase A of Zalo PC QR login: long-poll `chk_wait_scan&lang=<vi|en>` until scanned, renewed (`-20`),
    /// rejected (`18010`), expired, or cancelled.
    pub async fn wait_for_qr_scan<F>(
        &self,
        qr: &QrSession,
        language: Language,
        is_cancelled: F,
    ) -> Result<QrScanResult>
    where
        F: Fn() -> bool,
    {
        if qr.chk_wait_scan.is_empty() {
            bail!("QR session missing chk_wait_scan URL");
        }
        let poll_url = if qr.chk_wait_scan.contains("lang=") {
            qr.chk_wait_scan.clone()
        } else {
            let sep = if qr.chk_wait_scan.contains('?') { '&' } else { '?' };
            format!("{}{sep}lang={}", qr.chk_wait_scan, language.code())
        };

        let total_secs = qr.timeout_secs.max(30);
        let deadline = Instant::now() + Duration::from_secs(total_secs);
        let mut attempt = 0u32;

        loop {
            if is_cancelled() {
                return Ok(QrScanResult::Cancelled);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(QrScanResult::Expired);
            }
            attempt += 1;
            debug!("QR wait-scan attempt #{attempt}: {poll_url}");
            match self.poll_qr_once(&poll_url, remaining.as_secs().clamp(5, 35)).await? {
                QrPollOutcome::Timeout408 => {
                    if is_cancelled() {
                        return Ok(QrScanResult::Cancelled);
                    }
                    if Instant::now() >= deadline {
                        return Ok(QrScanResult::Expired);
                    }
                    continue;
                }
                QrPollOutcome::Success(data) => {
                    let display_name = data["display_name"]
                        .as_str()
                        .unwrap_or("Zalo User")
                        .to_string();
                    let avatar = data["avatar"].as_str().unwrap_or_default().to_string();
                    info!("QR scanned by user '{display_name}' on attempt #{attempt}");
                    return Ok(QrScanResult::Scanned {
                        display_name,
                        avatar,
                        raw: data,
                    });
                }
                QrPollOutcome::RenewQr(new_qr) => {
                    info!("Server requested multi-layer QR renewal (-20)");
                    return Ok(QrScanResult::RenewQr(new_qr));
                }
                QrPollOutcome::Rejected { message, .. } => {
                    return Ok(QrScanResult::Rejected(message));
                }
                QrPollOutcome::Error { code, message } => {
                    warn!("QR wait-scan error ({code}): {message}");
                    bail!("{message} (mã {code})");
                }
            }
        }
    }

    /// Phase B of Zalo PC QR login: long-poll `chk_wait_cfirm` (`pc-status`) until user taps Confirm on mobile.
    /// Automatically injects the returned `zpw_sek` session cookie into the client cookie jar!
    pub async fn wait_for_qr_confirm<F>(
        &self,
        qr: &QrSession,
        is_cancelled: F,
    ) -> Result<QrConfirmData>
    where
        F: Fn() -> bool,
    {
        if qr.chk_wait_cfirm.is_empty() {
            bail!("QR session missing chk_wait_cfirm URL");
        }
        let total_secs = qr.timeout_secs.max(30);
        let deadline = Instant::now() + Duration::from_secs(total_secs);
        let mut attempt = 0u32;

        loop {
            if is_cancelled() {
                bail!("QR login cancelled");
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("Hết thời gian chờ xác nhận trên điện thoại.");
            }
            attempt += 1;
            debug!("QR wait-confirm attempt #{attempt}: {}", qr.chk_wait_cfirm);
            match self
                .poll_qr_once(&qr.chk_wait_cfirm, remaining.as_secs().clamp(5, 35))
                .await?
            {
                QrPollOutcome::Timeout408 => {
                    if is_cancelled() {
                        bail!("QR login cancelled");
                    }
                    if Instant::now() >= deadline {
                        bail!("Hết thời gian chờ xác nhận trên điện thoại.");
                    }
                    continue;
                }
                QrPollOutcome::Success(data) => {
                    let uid = json_val_to_string(&data["uid"]);
                    let dkey = data["dkey"].as_str().map(|s| s.to_string());
                    let zpw_sek = data["zpw_sek"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                    if !zpw_sek.is_empty() {
                        // Critical: match Electron `$zelectron.setAppCookie(e.zpw_sek)` BEFORE getLoginInfo!
                        self.set_app_cookie(&zpw_sek);
                        info!("QR confirmed (uid={uid}): injected zpw_sek session cookie");
                    } else {
                        warn!("QR confirmed (uid={uid}) without zpw_sek field in JSON; relying on HTTP cookies");
                    }
                    let prof = &data["profile"];
                    let display_name = prof["display_name"]
                        .as_str()
                        .or_else(|| data["display_name"].as_str())
                        .map(|s| s.to_string());
                    let avatar = prof["avatar"]
                        .as_str()
                        .or_else(|| data["avatar"].as_str())
                        .map(|s| s.to_string());
                    let phone = prof["phonenum"]
                        .as_str()
                        .or_else(|| prof["phone_number"].as_str())
                        .map(|s| s.to_string());

                    return Ok(QrConfirmData {
                        uid,
                        dkey,
                        zpw_sek,
                        display_name,
                        avatar,
                        phone,
                        raw: data,
                    });
                }
                QrPollOutcome::RenewQr(_) => {
                    bail!("Yêu cầu làm mới mã QR — vui lòng quét lại.");
                }
                QrPollOutcome::Rejected { message, .. } => {
                    bail!("{message}");
                }
                QrPollOutcome::Error { code, message } => {
                    warn!("QR wait-confirm error ({code}): {message}");
                    bail!("{message} (mã {code})");
                }
            }
        }
    }

    /// `GET /api/login/getCaptcha`
    pub async fn get_captcha(&self) -> Result<Value> {
        let (url_base, imei, comp) = {
            let st = self.state.read();
            (
                st.endpoints.url_for(ServiceDomain::Auth, "/api/login/getCaptcha"),
                st.imei.clone(),
                st.computer_name.clone(),
            )
        };
        let now_ms = Utc::now().timestamp_millis();
        let enc = ParamsEncryptor::new(client_type::API_TYPE_DESKTOP, &imei, now_ms)?;
        let payload = json!({
            "client_time": now_ms / 1000,
            "imei": imei,
            "computer_name": comp,
        });
        let q = enc.build_signed_params(
            "getcaptcha",
            &payload.to_string(),
            client_type::API_TYPE_DESKTOP,
            client_type::CLIENT_VERSION,
        )?;
        let resp = self.http.get(&url_base).query(&q).send().await?;
        self.record_response_cookies(&resp);
        let outer: Value = resp.json().await?;
        if let Some(s) = outer["data"].as_str() {
            if let Ok(pt) = enc.decrypt_response(s) {
                if let Ok(v) = serde_json::from_str(&pt) {
                    return Ok(v);
                }
            }
        }
        Ok(outer)
    }

    /// `POST /api/login/loginByPasswv2` (with exact PasswordCipher + ParamsEncryptor).
    pub async fn login_password_v2(
        &self,
        phone: &str,
        password: &str,
        captcha_token: &str,
        captcha_answer: &str,
        iso_country: &str,
        language: Language,
    ) -> Result<Value> {
        let (url_base, imei, comp) = {
            let st = self.state.read();
            (
                st.endpoints.url_for(ServiceDomain::Auth, "/api/login/loginByPasswv2"),
                st.imei.clone(),
                st.computer_name.clone(),
            )
        };
        let pw_cipher = PasswordCipher::new(phone, &imei)?;
        let enc_pw = pw_cipher.encrypt_password(password)?;
        let now_ms = Utc::now().timestamp_millis();
        let enc = ParamsEncryptor::new(client_type::API_TYPE_DESKTOP, &imei, now_ms)?;
        let payload = json!({
            "phone_num": phone,
            "iso_country_code": iso_country,
            "password": enc_pw,
            "salt": pw_cipher.salt,
            "cptch_token": captcha_token,
            "cptch_answer": captcha_answer,
            "make_answer": false,
            "language": language.code(),
            "logged_uids": "",
            "computer_name": comp,
            "imei": imei,
        });
        let form = enc.build_signed_params(
            "loginbypasswv2",
            &payload.to_string(),
            client_type::API_TYPE_DESKTOP,
            client_type::CLIENT_VERSION,
        )?;
        let resp = self.http.post(&url_base).form(&form).send().await?;
        self.record_response_cookies(&resp);
        let outer: Value = resp.json().await?;
        let parsed = if let Some(s) = outer["data"].as_str() {
            if let Ok(pt) = enc.decrypt_response(s) {
                serde_json::from_str::<Value>(&pt).unwrap_or(outer)
            } else {
                outer
            }
        } else {
            outer
        };
        if parsed["error_code"].as_i64() == Some(0) {
            if let Some(sek) = parsed["data"]["zpw_sek"].as_str() {
                self.set_app_cookie(sek);
            }
        }
        Ok(parsed)
    }

    /// `GET /api/login/getLoginInfo` — retrieves `zpw_enk` (AES cipher key), `zpw_ws`, and `zpw_service_map_v3`.
    pub async fn get_login_info(
        &self,
        language: Language,
        confirm_hint: Option<&QrConfirmData>,
    ) -> Result<LoginSession> {
        let (url_base, imei, comp, domain, existing_endpoints, existing_sek) = {
            let st = self.state.read();
            (
                st.endpoints.url_for(ServiceDomain::Auth, "/api/login/getLoginInfo"),
                st.imei.clone(),
                st.computer_name.clone(),
                st.endpoints.base_domain.clone(),
                st.endpoints.clone(),
                st.zpw_sek
                    .clone()
                    .or_else(|| st.cookies_map.get("zpw_sek").cloned())
                    .unwrap_or_default(),
            )
        };
        let now_ms = Utc::now().timestamp_millis();
        let enc = ParamsEncryptor::new(client_type::API_TYPE_DESKTOP, &imei, now_ms)?;
        let payload = json!({
            "imei": imei,
            "computer_name": comp,
            "language": language.code(),
            "ts": now_ms,
        });
        let q = enc.build_signed_params(
            "getlogininfo",
            &payload.to_string(),
            client_type::API_TYPE_DESKTOP,
            client_type::CLIENT_VERSION,
        )?;

        let resp = self.http.get(&url_base).query(&q).send().await?;
        self.record_response_cookies(&resp);
        let outer: Value = resp.json().await.context("parse getLoginInfo outer JSON")?;
        let inner: Value = if let Some(s) = outer["data"].as_str() {
            serde_json::from_str(&enc.decrypt_response(s)?)
                .context("parse getLoginInfo decrypted inner JSON")?
        } else {
            outer
        };
        if inner["error_code"].as_i64().unwrap_or(-1) != 0 {
            bail!(
                "getLoginInfo failed ({}): {}",
                inner["error_code"],
                inner["error_message"]
            );
        }
        let d = &inner["data"];

        // UID can be string or integer, or absent in getLoginInfo (present in confirm_hint / send2me_id)
        let mut uid = json_val_to_string(&d["uid"]);
        if uid.is_empty() {
            uid = json_val_to_string(&d["send2me_id"]);
        }
        if uid.is_empty() {
            if let Some(h) = confirm_hint {
                uid = h.uid.clone();
            }
        }

        // Critical: Zalo getLoginInfo returns `zpw_enk` (Base64 AES key), while `zpw_sek` is the auth cookie!
        let zpw_enk = d["zpw_enk"]
            .as_str()
            .or_else(|| d["zpw_sek"].as_str())
            .ok_or_else(|| anyhow!("getLoginInfo missing zpw_enk encryption key"))?
            .to_string();

        let zpw_sek = confirm_hint
            .map(|h| h.zpw_sek.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| d["zpw_sek"].as_str().map(|s| s.to_string()))
            .filter(|s| !s.is_empty())
            .unwrap_or(existing_sek);

        let ws_urls: Vec<String> = d["zpw_ws"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let mut endpoints = existing_endpoints;
        endpoints.apply_server_map(&d["zpw_service_map_new"], None);
        endpoints.apply_server_map(&d["zpw_service_map_v3"], Some(&ws_urls));

        let mut cookies = self.state.read().cookies_map.clone();
        if !zpw_sek.is_empty() {
            cookies.insert("zpw_sek".to_string(), zpw_sek.clone());
        }

        self.set_session_credentials(
            uid.clone(),
            zpw_sek.clone(),
            zpw_enk.clone(),
            Some(endpoints.clone()),
            Some(cookies.clone()),
        )?;

        let display_name = d["display_name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .or_else(|| confirm_hint.and_then(|h| h.display_name.clone()))
            .unwrap_or_else(|| "Zalo User".to_string());
        let avatar_url = d["avatar"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .or_else(|| confirm_hint.and_then(|h| h.avatar.clone()))
            .unwrap_or_default();
        let phone = d["phone_number"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .or_else(|| confirm_hint.and_then(|h| h.phone.clone()))
            .unwrap_or_default();
        let dkey = d["dkey"]
            .as_str()
            .map(|s| s.to_string())
            .or_else(|| confirm_hint.and_then(|h| h.dkey.clone()));

        Ok(LoginSession {
            uid: uid.clone(),
            imei,
            zpw_sek,
            zpw_enk,
            dkey,
            domain,
            cookies,
            endpoints,
            is_demo: false,
            profile: UserProfile {
                uid,
                display_name,
                avatar_url,
                phone,
                ..Default::default()
            },
        })
    }

    // =========================================================================
    // GENERIC AUTHENTICATED ENCRYPTED API CALLS (COVERS ALL 454 ENDPOINTS)
    // =========================================================================

    pub async fn call_encrypted_get(
        &self,
        domain: ServiceDomain,
        path: &str,
        payload: &Value,
    ) -> Result<Value> {
        let enc_params = self.encode_sek(payload)?;
        let base = self.state.read().endpoints.url_for(domain, path);
        let url = format!(
            "{base}?{}&params={}",
            self.common_query(),
            urlencoding::encode(&enc_params)
        );
        let resp = self.http.get(&url).send().await?;
        self.record_response_cookies(&resp);
        let val: Value = resp.json().await?;
        Ok(self.decrypt_if_needed(val))
    }

    pub async fn call_encrypted_post(
        &self,
        domain: ServiceDomain,
        path: &str,
        payload: &Value,
    ) -> Result<Value> {
        let enc_params = self.encode_sek(payload)?;
        let base = self.state.read().endpoints.url_for(domain, path);
        let url = format!("{base}?{}", self.common_query());
        let body = format!("params={}", urlencoding::encode(&enc_params));
        let resp = self
            .http
            .post(&url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await?;
        self.record_response_cookies(&resp);
        let val: Value = resp.json().await?;
        Ok(self.decrypt_if_needed(val))
    }

    // =========================================================================
    // TYPED FEATURE METHODS (PROFILE, FRIENDS, GROUPS, CHAT, MEDIA, POLL, TODO)
    // =========================================================================

    pub async fn get_me(&self) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Profile,
            "/api/social/profile/me",
            &json!({ "avatar_size": limits::AVATAR_SIZE, "imei": self.imei() }),
        )
        .await
    }

    pub async fn get_friends_list(&self) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Profile,
            "/api/social/friend/getfriends",
            &json!({
                "incInvalid": 1,
                "page": 1,
                "count": 20000,
                "avatar_size": limits::AVATAR_SIZE,
                "actiontime": 0,
                "imei": self.imei()
            }),
        )
        .await
    }

    pub async fn get_group_list_v4(&self) -> Result<Value> {
        let base = self
            .state
            .read()
            .endpoints
            .url_for(ServiceDomain::Group, "/api/group/getlg/v4");
        let url = format!("{base}?{}", self.common_query());
        let resp = self.http.get(&url).send().await?;
        let val: Value = resp.json().await?;
        Ok(self.decrypt_if_needed(val))
    }

    pub async fn get_group_info(&self, grid_ver_map: &HashMap<String, i64>) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Group,
            "/api/group/getmg-v2",
            &json!({ "gridVerMap": serde_json::to_string(grid_ver_map)? }),
        )
        .await
    }

    pub async fn send_text(
        &self,
        conv_id: &str,
        is_group: bool,
        message: &str,
        client_id: i64,
    ) -> Result<Value> {
        if is_group {
            let grid = conv_id.trim_start_matches(limits::GROUPID_PREFIX);
            self.call_encrypted_post(
                ServiceDomain::Group,
                "/api/group/sendmsg",
                &json!({
                    "message": message,
                    "clientId": client_id,
                    "grid": grid,
                    "visibility": 0,
                    "imei": self.imei()
                }),
            )
            .await
        } else {
            self.call_encrypted_post(
                ServiceDomain::Chat,
                "/api/message/sms",
                &json!({
                    "message": message,
                    "clientId": client_id,
                    "toid": conv_id,
                    "imei": self.imei()
                }),
            )
            .await
        }
    }

    pub async fn send_quote(
        &self,
        conv_id: &str,
        is_group: bool,
        message: &str,
        quote: &QuoteRef,
        client_id: i64,
    ) -> Result<Value> {
        let mut body = json!({
            "message": message,
            "clientId": client_id,
            "qmsgOwner": quote.from_uid,
            "qmsgId": quote.msg_id,
            "qmsgCliId": quote.cli_msg_id,
            "qmsgType": quote.msg_type,
            "qmsgTs": quote.ts_ms,
            "qmsg": quote.preview,
            "imei": self.imei(),
        });
        if is_group {
            body["grid"] = json!(conv_id.trim_start_matches(limits::GROUPID_PREFIX));
            self.call_encrypted_post(ServiceDomain::Group, "/api/group/quote", &body)
                .await
        } else {
            body["toid"] = json!(conv_id);
            self.call_encrypted_post(ServiceDomain::Chat, "/api/message/quote", &body)
                .await
        }
    }

    pub async fn send_reaction(
        &self,
        conv_id: &str,
        is_group: bool,
        msg_id: &str,
        cli_msg_id: &str,
        r_icon: &str,
    ) -> Result<Value> {
        let react_list = json!([{
            "gMsgID": msg_id,
            "cMsgID": cli_msg_id,
            "rIcon": r_icon,
            "rType": 5,
            "source": 6
        }]);
        if is_group {
            self.call_encrypted_post(
                ServiceDomain::Reaction,
                "/api/group/reaction",
                &json!({
                    "grid": conv_id.trim_start_matches(limits::GROUPID_PREFIX),
                    "react_list": react_list,
                    "imei": self.imei()
                }),
            )
            .await
        } else {
            self.call_encrypted_post(
                ServiceDomain::Reaction,
                "/api/message/reaction",
                &json!({
                    "toid": conv_id,
                    "react_list": react_list,
                    "imei": self.imei()
                }),
            )
            .await
        }
    }

    pub async fn send_typing(&self, conv_id: &str, is_group: bool) -> Result<Value> {
        if is_group {
            self.call_encrypted_post(
                ServiceDomain::Group,
                "/api/group/typing",
                &json!({ "grid": conv_id.trim_start_matches(limits::GROUPID_PREFIX), "imei": self.imei() }),
            )
            .await
        } else {
            self.call_encrypted_post(
                ServiceDomain::Chat,
                "/api/message/typing",
                &json!({ "toid": conv_id, "destType": 3, "imei": self.imei() }),
            )
            .await
        }
    }

    pub async fn undo_message(
        &self,
        conv_id: &str,
        is_group: bool,
        msg_id: &str,
        cli_msg_id: &str,
        client_id: i64,
    ) -> Result<Value> {
        if is_group {
            self.call_encrypted_post(
                ServiceDomain::Group,
                "/api/group/undomsg",
                &json!({
                    "msgId": msg_id,
                    "grid": conv_id.trim_start_matches(limits::GROUPID_PREFIX),
                    "clientId": client_id,
                    "visibility": 0,
                    "cliMsgIdUndo": cli_msg_id,
                    "imei": self.imei()
                }),
            )
            .await
        } else {
            self.call_encrypted_post(
                ServiceDomain::Chat,
                "/api/message/undo",
                &json!({
                    "msgId": msg_id,
                    "toid": conv_id,
                    "clientId": client_id,
                    "cliMsgIdUndo": cli_msg_id
                }),
            )
            .await
        }
    }

    pub async fn send_sticker(
        &self,
        conv_id: &str,
        is_group: bool,
        sticker_id: i32,
        cate_id: i32,
        sticker_type: i32,
        client_id: i64,
    ) -> Result<Value> {
        let mut body = json!({
            "stickerId": sticker_id,
            "cateId": cate_id,
            "type": sticker_type,
            "clientId": client_id,
            "imei": self.imei(),
        });
        if is_group {
            body["grid"] = json!(conv_id.trim_start_matches(limits::GROUPID_PREFIX));
            self.call_encrypted_post(ServiceDomain::Group, "/api/group/sticker", &body)
                .await
        } else {
            body["toid"] = json!(conv_id);
            self.call_encrypted_post(ServiceDomain::Chat, "/api/message/sticker", &body)
                .await
        }
    }

    pub async fn send_file_multipart(
        &self,
        conv_id: &str,
        is_group: bool,
        file_path: &Path,
        client_id: i64,
    ) -> Result<Value> {
        let bytes = tokio::fs::read(file_path).await?;
        let fname = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attachment.bin")
            .to_string();
        let (path, ftype, payload) = if is_group {
            (
                "/api/group/sharefile_full",
                11,
                json!({ "grid": conv_id.trim_start_matches(limits::GROUPID_PREFIX), "clientId": client_id.to_string() }),
            )
        } else {
            (
                "/api/message/sharefile_full",
                2,
                json!({ "toid": conv_id, "clientId": client_id.to_string() }),
            )
        };
        let enc_params = self.encode_sek(&payload)?;
        let base = self.state.read().endpoints.url_for(ServiceDomain::File, path);
        let url = format!(
            "{base}?{}&params={}&type={ftype}",
            self.common_query(),
            urlencoding::encode(&enc_params)
        );
        let part = reqwest::multipart::Part::bytes(bytes).file_name(fname);
        let form = reqwest::multipart::Form::new().part("fileContent", part);
        let resp = self.http.post(&url).multipart(form).send().await?;
        let val: Value = resp.json().await?;
        Ok(self.decrypt_if_needed(val))
    }

    pub async fn create_poll(
        &self,
        group_id: &str,
        question: &str,
        options: &[String],
        allow_multi: bool,
        anonymous: bool,
    ) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::GroupPoll,
            "/api/poll/create",
            &json!({
                "group_id": group_id.trim_start_matches(limits::GROUPID_PREFIX),
                "question": question,
                "options": options,
                "allow_multi_choices": allow_multi,
                "hide_vote_preview": anonymous,
                "imei": self.imei()
            }),
        )
        .await
    }

    pub async fn create_todo(
        &self,
        title: &str,
        description: &str,
        assignees: &[String],
        due_ms: Option<i64>,
    ) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Board,
            "/api/board/personal/todo/create",
            &json!({
                "title": title,
                "description": description,
                "assignees": assignees,
                "due": due_ms.unwrap_or(0),
                "imei": self.imei()
            }),
        )
        .await
    }

    pub async fn request_call(&self, callee_id: &str, call_id: &str, is_video: bool) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::VoiceCall,
            "/api/voicecall/requestcall",
            &json!({
                "calleeId": callee_id,
                "callId": call_id,
                "codec": "[]",
                "typeRequest": if is_video { 1 } else { 0 },
                "imei": self.imei()
            }),
        )
        .await
    }

    pub async fn logout(&self) -> Result<Value> {
        let base = self
            .state
            .read()
            .endpoints
            .url_for(ServiceDomain::Auth, "/api/login/logOut");
        let url = format!("{base}?{}", self.common_query());
        let resp = self.http.get(&url).send().await?;
        Ok(resp.json().await.unwrap_or(Value::Null))
    }
}
