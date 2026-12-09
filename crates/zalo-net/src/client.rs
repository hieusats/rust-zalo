//! Full Zalo PC 26.11.12 HTTP API client with persistent cookies, ParamsEncryptor,
//! PasswordCipher, ZpwSekCipher, signkey generation, 19000 unencrypted fallback,
//! E2EE HTTP transport, and chunked file uploads.

use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use parking_lot::RwLock;
use reqwest::cookie::{CookieStore, Jar};
use reqwest::header::{HeaderMap, HeaderValue, COOKIE, ORIGIN, REFERER, USER_AGENT};
use reqwest::{Client, Url};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

use zalo_protocol::constants::{cli_msg_type, client_type, limits, msg_type};
use zalo_protocol::crypto::{sign_key, ParamsEncryptor, PasswordCipher, ZpwSekCipher};
use zalo_protocol::endpoints::{ServiceDomain, ServiceEndpoints};
use zalo_protocol::models::*;

/// Server error code indicating that pre-auth `ParamsEncryptor` is rejected and client
/// must disable `encrypt_param_enabled` and retry with unencrypted signed params.
pub const ERR_DISABLE_ENCRYPT_PARAM: i64 = 19000;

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

pub(crate) fn json_val_to_string(v: &Value) -> String {
    if let Some(s) = v.as_str() {
        s.to_string()
    } else if let Some(n) = v.as_i64() {
        n.to_string()
    } else if let Some(n) = v.as_u64() {
        n.to_string()
    } else if let Some(b) = v.as_bool() {
        b.to_string()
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

pub fn canonical_reaction(r_icon: &str) -> (&'static str, i32) {
    match r_icon.trim() {
        "" => ("", -1),
        "/-heart" | "❤️" | "❤" => ("/-heart", 5),
        "/-strong" | "👍" => ("/-strong", 3),
        ":>" | "😆" | "😂" | "😄" => (":>", 0),
        ":o" | "😮" => (":o", 32),
        ":-((" | "😢" => (":-((", 2),
        ":-h" | "😠" | "😡" => (":-h", 20),
        _ => ("/-heart", 5),
    }
}

#[derive(Default)]
pub(crate) struct ClearableCookieJar(RwLock<Jar>);

impl ClearableCookieJar {
    pub(crate) fn add_cookie_str(&self, cookie: &str, url: &Url) {
        self.0.read().add_cookie_str(cookie, url);
    }

    pub(crate) fn clear(&self) {
        *self.0.write() = Jar::default();
    }
}

impl CookieStore for ClearableCookieJar {
    fn set_cookies(&self, cookie_headers: &mut dyn Iterator<Item = &HeaderValue>, url: &Url) {
        self.0.read().set_cookies(cookie_headers, url);
    }

    fn cookies(&self, url: &Url) -> Option<HeaderValue> {
        self.0.read().cookies(url)
    }
}

fn host_covered_by_apex(host: &str, apex: &str) -> bool {
    host.eq_ignore_ascii_case(apex)
        || (host.len() > apex.len()
            && host.as_bytes()[host.len() - apex.len()..].eq_ignore_ascii_case(apex.as_bytes())
            && host.as_bytes()[host.len() - apex.len() - 1] == b'.')
}

#[derive(Debug, Clone)]
pub struct DetachedLogout {
    url: String,
    cookie_header: String,
    domain: String,
    proxy_url: String,
}

#[derive(Clone)]
pub struct ZaloApiClient {
    pub(crate) http: Client,
    pub(crate) http_cdn: Client,
    pub(crate) cookie_jar: Arc<ClearableCookieJar>,
    pub(crate) state: Arc<RwLock<ApiState>>,
}

pub(crate) struct ApiState {
    pub(crate) imei: String,
    pub(crate) computer_name: String,
    pub(crate) endpoints: ServiceEndpoints,
    /// Session auth cookie (`zpw_sek`) sent via `Cookie: zpw_sek=...`.
    pub(crate) zpw_sek: Option<String>,
    /// Base64 AES-CBC encryption key (`zpw_enk`) returned by `getLoginInfo`.
    pub(crate) zpw_enk: Option<String>,
    pub(crate) sek_cipher: Option<ZpwSekCipher>,
    pub(crate) uid: Option<String>,
    pub(crate) send2me_id: Option<String>,
    pub(crate) cookies_map: HashMap<String, String>,
    pub(crate) encrypt_param_enabled: bool,
    pub(crate) proxy_url: String,
}

impl ZaloApiClient {
    pub fn new(domain: &str, imei: String, computer_name: String) -> Result<Self> {
        Self::new_with_proxy(domain, imei, computer_name, None)
    }

    pub fn new_with_proxy(
        domain: &str,
        imei: String,
        computer_name: String,
        proxy_url: Option<&str>,
    ) -> Result<Self> {
        let cookie_jar = Arc::new(ClearableCookieJar::default());
        let mut headers = HeaderMap::new();
        headers.insert(USER_AGENT, HeaderValue::from_static(client_type::USER_AGENT));
        let origin = format!("https://chat.{domain}");
        if let Ok(v) = HeaderValue::from_str(&origin) {
            headers.insert(ORIGIN, v);
        }
        if let Ok(v) = HeaderValue::from_str(&format!("{origin}/")) {
            headers.insert(REFERER, v);
        }

        let clean_proxy = proxy_url.unwrap_or("").trim().to_string();
        let mut builder = Client::builder()
            .cookie_provider(cookie_jar.clone())
            .default_headers(headers)
            .timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(8);
        if !clean_proxy.is_empty() {
            let proxy = reqwest::Proxy::all(&clean_proxy)
                .with_context(|| format!("invalid proxy URL '{clean_proxy}'"))?;
            builder = builder.proxy(proxy);
        }
        let http = builder.build().context("build reqwest client")?;

        let mut cdn_headers = HeaderMap::new();
        cdn_headers.insert(USER_AGENT, HeaderValue::from_static(client_type::USER_AGENT));
        let mut cdn_builder = Client::builder()
            .default_headers(cdn_headers)
            .timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(8);
        if !clean_proxy.is_empty() {
            let proxy = reqwest::Proxy::all(&clean_proxy)
                .with_context(|| format!("invalid proxy URL '{clean_proxy}'"))?;
            cdn_builder = cdn_builder.proxy(proxy);
        }
        let http_cdn = cdn_builder.build().context("build reqwest CDN client")?;

        Ok(Self {
            http,
            http_cdn,
            cookie_jar,
            state: Arc::new(RwLock::new(ApiState {
                imei,
                computer_name,
                endpoints: ServiceEndpoints::for_domain(domain),
                zpw_sek: None,
                zpw_enk: None,
                sek_cipher: None,
                uid: None,
                send2me_id: None,
                cookies_map: HashMap::new(),
                encrypt_param_enabled: true,
                proxy_url: clean_proxy,
            })),
        })
    }

    pub fn proxy_url(&self) -> String {
        self.state.read().proxy_url.clone()
    }

    pub fn imei(&self) -> String {
        self.state.read().imei.clone()
    }

    pub fn computer_name(&self) -> String {
        self.state.read().computer_name.clone()
    }

    pub fn uid(&self) -> Option<String> {
        self.state.read().uid.clone()
    }

    pub fn send2me_id(&self) -> Option<String> {
        self.state.read().send2me_id.clone()
    }

    pub fn set_send2me_id(&self, id: Option<String>) {
        self.state.write().send2me_id = id.filter(|s| !s.trim().is_empty());
    }

    pub fn session_meta(&self) -> SessionMeta {
        SessionMeta {
            send2me_id: self.send2me_id(),
        }
    }

    pub fn encrypt_param_enabled(&self) -> bool {
        self.state.read().encrypt_param_enabled
    }

    pub fn set_encrypt_param_enabled(&self, enabled: bool) {
        self.state.write().encrypt_param_enabled = enabled;
    }

    pub fn endpoints(&self) -> ServiceEndpoints {
        self.state.read().endpoints.clone()
    }

    pub fn current_ws_urls(&self) -> Vec<String> {
        self.state.read().endpoints.ws_urls.clone()
    }

    pub fn override_endpoints(&self, endpoints: ServiceEndpoints) {
        self.state.write().endpoints = endpoints;
    }

    pub fn is_kickout_response(val: &Value) -> bool {
        val.get("error_code").and_then(|c| {
            c.as_i64()
                .or_else(|| c.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
        }) == Some(client_type::ERR_KICKOUT as i64)
    }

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
            ("https://zaloapp.com/", "zaloapp.com"),
        ] {
            if let Ok(url) = Url::parse(base) {
                self.cookie_jar
                    .add_cookie_str(&format!("zpw_sek={trimmed}; Domain={dom}; Path=/"), &url);
            }
        }
        let custom_domain = !domain.eq_ignore_ascii_case("zalo.me")
            && !domain.eq_ignore_ascii_case("zaloapp.com");
        if custom_domain {
            if let Ok(url) = Url::parse(&format!("https://{domain}/")) {
                self.cookie_jar
                    .add_cookie_str(&format!("zpw_sek={trimmed}; Domain={domain}; Path=/"), &url);
            }
        }
        if let Ok(url) = Url::parse(&auth_url) {
            let covered = url.host_str().is_some_and(|h| {
                host_covered_by_apex(h, "zalo.me")
                    || host_covered_by_apex(h, "zaloapp.com")
                    || (custom_domain && host_covered_by_apex(h, &domain))
            });
            if !covered {
                self.cookie_jar
                    .add_cookie_str(&format!("zpw_sek={trimmed}; Path=/"), &url);
            }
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

        let ck_snapshot = self.state.read().cookies_map.clone();
        if let Ok(url) = Url::parse(&format!("https://{domain}/")) {
            for (k, v) in &ck_snapshot {
                if k == "zpw_sek" {
                    continue;
                }
                self.cookie_jar
                    .add_cookie_str(&format!("{k}={v}; Domain={domain}; Path=/"), &url);
            }
        }
        if let Ok(url) = Url::parse(&auth_url) {
            let covered = url
                .host_str()
                .is_some_and(|h| host_covered_by_apex(h, &domain));
            if !covered {
                for (k, v) in &ck_snapshot {
                    if k == "zpw_sek" {
                        continue;
                    }
                    self.cookie_jar
                        .add_cookie_str(&format!("{k}={v}; Path=/"), &url);
                }
            }
        }
        Ok(())
    }

    pub fn clear_session(&self) {
        {
            let mut st = self.state.write();
            st.zpw_sek = None;
            st.zpw_enk = None;
            st.sek_cipher = None;
            st.uid = None;
            st.send2me_id = None;
            st.cookies_map.clear();
        }
        self.cookie_jar.clear();
    }

    pub fn cookie_header_for_ws(&self) -> String {
        let st = self.state.read();
        st.cookies_map
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    pub(crate) fn record_response_cookies(&self, resp: &reqwest::Response) {
        let mut st = self.state.write();
        for c in resp.cookies() {
            if c.value().is_empty() || c.max_age().is_some_and(|d| d.is_zero()) {
                st.cookies_map.remove(c.name());
            } else {
                st.cookies_map
                    .insert(c.name().to_string(), c.value().to_string());
            }
        }
    }

    pub(crate) fn common_query(&self) -> String {
        format!(
            "zpw_ver={}&zpw_type={}",
            client_type::CLIENT_VERSION,
            client_type::API_TYPE_DESKTOP
        )
    }

    pub(crate) fn encode_sek(&self, payload: &Value) -> Result<String> {
        let st = self.state.read();
        let cipher = st
            .sek_cipher
            .as_ref()
            .ok_or_else(|| anyhow!("not authenticated: missing zpw_enk/zpw_sek"))?;
        let s = serde_json::to_string(payload)?;
        cipher.encode_aes(&s)
    }

    pub(crate) fn encode_sek_str(&self, raw: &str) -> Result<String> {
        let st = self.state.read();
        let cipher = st
            .sek_cipher
            .as_ref()
            .ok_or_else(|| anyhow!("not authenticated: missing zpw_enk/zpw_sek"))?;
        cipher.encode_aes(raw)
    }

    pub(crate) fn decrypt_if_needed(&self, path: &str, val: Value) -> Result<Value> {
        let outer_code = val.get("error_code").and_then(|c| {
            c.as_i64()
                .or_else(|| c.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
        });
        if outer_code == Some(0) {
            if let Some(data_str) = val.get("data").and_then(|d| d.as_str()) {
                if !data_str.is_empty() {
                    let st = self.state.read();
                    if let Some(cipher) = &st.sek_cipher {
                        let pt = cipher.decode_aes(data_str).map_err(|e| {
                            warn!("Zalo HTTP API {path} failed to decrypt data: {e}");
                            anyhow!("Zalo HTTP API {path} failed to decrypt data: {e}")
                        })?;
                        let parsed: Value = serde_json::from_str(&pt).map_err(|e| {
                            warn!("Zalo HTTP API {path} decrypted data JSON parse failed: {e}");
                            anyhow!("Zalo HTTP API {path} decrypted data JSON parse failed: {e}")
                        })?;
                        if parsed.get("error_code").is_some() {
                            if Self::is_kickout_response(&parsed) {
                                let msg = parsed["error_message"].as_str().unwrap_or("");
                                warn!(
                                    "Zalo HTTP API {path} returned kickout error_code=600: {msg}"
                                );
                            }
                            return Ok(parsed);
                        }
                        return Ok(json!({
                            "error_code": 0,
                            "error_message": val.get("error_message").cloned().unwrap_or(Value::Null),
                            "data": parsed,
                        }));
                    }
                }
            }
        } else if Self::is_kickout_response(&val) {
            let msg = val["error_message"].as_str().unwrap_or("");
            warn!("Zalo HTTP API {path} returned outer kickout error_code=600: {msg}");
        }
        Ok(val)
    }

    pub(crate) async fn parse_json_response(
        &self,
        path: &str,
        resp: reqwest::Response,
    ) -> Result<Value> {
        self.record_response_cookies(&resp);
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            let snippet: String = text.trim().chars().take(240).collect();
            warn!("Zalo HTTP API {path} failed with HTTP {status}: {snippet}");
            return Err(anyhow!("HTTP {status} on {path}: {snippet}"));
        }
        let val: Value = resp
            .json()
            .await
            .with_context(|| format!("parse JSON response on {path}"))?;
        self.decrypt_if_needed(path, val)
    }

    fn build_unencrypted_signed_params(api_name: &str, payload: &Value) -> BTreeMap<String, String> {
        let mut params = BTreeMap::new();
        if let Some(obj) = payload.as_object() {
            for (k, v) in obj {
                let val_str = match v {
                    Value::String(s) => s.clone(),
                    Value::Null => String::new(),
                    other => other.to_string(),
                };
                params.insert(k.clone(), val_str);
            }
        }
        params.insert("type".to_string(), client_type::API_TYPE_DESKTOP.to_string());
        params.insert(
            "client_version".to_string(),
            client_type::CLIENT_VERSION.to_string(),
        );
        let sk = sign_key(api_name, &params);
        params.insert("signkey".to_string(), sk);
        params
    }

    /// Pre-auth signed GET supporting `ParamsEncryptor` AND automatic `19000` unencrypted fallback.
    pub(crate) async fn auth_signed_get(
        &self,
        api_name: &str,
        path: &str,
        payload: &Value,
    ) -> Result<Value> {
        let (url_base, imei, enc_enabled) = {
            let st = self.state.read();
            (
                st.endpoints.url_for(ServiceDomain::Auth, path),
                st.imei.clone(),
                st.encrypt_param_enabled,
            )
        };

        if enc_enabled {
            let now_ms = Utc::now().timestamp_millis();
            let enc = ParamsEncryptor::new(client_type::API_TYPE_DESKTOP, &imei, now_ms)?;
            let q = enc.build_signed_params(
                api_name,
                &payload.to_string(),
                client_type::API_TYPE_DESKTOP,
                client_type::CLIENT_VERSION,
            )?;
            let resp = self.http.get(&url_base).query(&q).send().await?;
            self.record_response_cookies(&resp);
            let outer: Value = resp
                .json()
                .await
                .with_context(|| format!("parse {path} outer JSON"))?;
            let outer_code = outer["error_code"].as_i64().unwrap_or(-1);
            if outer_code == ERR_DISABLE_ENCRYPT_PARAM {
                warn!("{path} returned error_code=19000 — disabling encrypt_param and retrying unencrypted");
                self.state.write().encrypt_param_enabled = false;
            } else if outer_code == 0 {
                if let Some(s) = outer["data"].as_str() {
                    let decrypted = enc.decrypt_response(s)?;
                    let inner: Value = serde_json::from_str(&decrypted)
                        .with_context(|| format!("parse {path} decrypted inner JSON"))?;
                    return Ok(inner);
                }
                return Ok(outer);
            } else {
                return Ok(outer);
            }
        }

        let plain_q = Self::build_unencrypted_signed_params(api_name, payload);
        let resp = self.http.get(&url_base).query(&plain_q).send().await?;
        self.record_response_cookies(&resp);
        resp.json()
            .await
            .with_context(|| format!("parse {path} unencrypted JSON"))
    }

    /// Pre-auth signed POST supporting `ParamsEncryptor` AND automatic `19000` unencrypted fallback.
    pub(crate) async fn auth_signed_post(
        &self,
        api_name: &str,
        path: &str,
        payload: &Value,
    ) -> Result<Value> {
        let (url_base, imei, enc_enabled) = {
            let st = self.state.read();
            (
                st.endpoints.url_for(ServiceDomain::Auth, path),
                st.imei.clone(),
                st.encrypt_param_enabled,
            )
        };

        if enc_enabled {
            let now_ms = Utc::now().timestamp_millis();
            let enc = ParamsEncryptor::new(client_type::API_TYPE_DESKTOP, &imei, now_ms)?;
            let form = enc.build_signed_params(
                api_name,
                &payload.to_string(),
                client_type::API_TYPE_DESKTOP,
                client_type::CLIENT_VERSION,
            )?;
            let resp = self.http.post(&url_base).form(&form).send().await?;
            self.record_response_cookies(&resp);
            let outer: Value = resp
                .json()
                .await
                .with_context(|| format!("parse {path} outer JSON"))?;
            let outer_code = outer["error_code"].as_i64().unwrap_or(-1);
            if outer_code == ERR_DISABLE_ENCRYPT_PARAM {
                warn!("{path} returned error_code=19000 — disabling encrypt_param and retrying unencrypted");
                self.state.write().encrypt_param_enabled = false;
            } else if outer_code == 0 {
                if let Some(s) = outer["data"].as_str() {
                    if let Ok(pt) = enc.decrypt_response(s) {
                        if let Ok(inner) = serde_json::from_str::<Value>(&pt) {
                            return Ok(inner);
                        }
                    }
                }
                return Ok(outer);
            } else {
                return Ok(outer);
            }
        }

        let plain_form = Self::build_unencrypted_signed_params(api_name, payload);
        let resp = self.http.post(&url_base).form(&plain_form).send().await?;
        self.record_response_cookies(&resp);
        resp.json()
            .await
            .with_context(|| format!("parse {path} unencrypted JSON"))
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
        let ws_urls: Vec<String> = data
            .get("zpw_ws")
            .or_else(|| settings.and_then(|s| s.get("zpw_ws")))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let service_map_new = data
            .get("zpw_service_map_new")
            .or_else(|| settings.and_then(|s| s.get("zpw_service_map_new")));
        let service_map_v3 = data
            .get("zpw_service_map_v3")
            .or_else(|| settings.and_then(|s| s.get("zpw_service_map_v3")));

        {
            let mut st = self.state.write();
            st.encrypt_param_enabled = enc_enabled;
            if let Some(m) = service_map_new {
                st.endpoints.apply_server_map(m, None);
            }
            if let Some(m) = service_map_v3 {
                st.endpoints.apply_server_map(m, Some(&ws_urls));
            } else if !ws_urls.is_empty() {
                st.endpoints.ws_urls = ws_urls;
            }
        }

        let socket_settings = settings
            .and_then(|s| s.get("features"))
            .and_then(|f| f.get("socket"));
        let positive_u64 = |v: Option<&Value>| -> Option<u64> {
            let v = v?;
            v.as_u64()
                .or_else(|| v.as_i64().filter(|&n| n > 0).map(|n| n as u64))
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
                .filter(|&n| n > 0)
        };
        let socket_ping_interval_secs =
            positive_u64(socket_settings.and_then(|s| s.get("ping_interval")))
                .map(|ms| (ms / 1000).clamp(15, 300))
                .unwrap_or(60);
        let establish_timeout_ms =
            positive_u64(socket_settings.and_then(|s| s.get("establish_timeout")))
                .map(|ms| ms.clamp(3_000, 60_000))
                .unwrap_or(15_000);
        let authen_timeout_ms =
            positive_u64(socket_settings.and_then(|s| s.get("timeout_authen")))
                .map(|ms| ms.clamp(3_000, 60_000))
                .unwrap_or(15_000);
        let keepalive_duration_secs = positive_u64(
            settings
                .and_then(|s| s.get("keepalive"))
                .and_then(|k| k.get("keepalive_duration")),
        )
        .map(|secs| secs.clamp(30, 600))
        .unwrap_or(120);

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
            socket_ping_interval_secs,
            keepalive_duration_secs,
            establish_timeout_ms,
            authen_timeout_ms,
            raw: body,
        })
    }

    /// `GET /api/login/reqqr` — requests a real live Zalo QR code PNG + long-poll URLs!
    pub async fn request_qr(&self, language: Language) -> Result<QrSession> {
        let (imei, comp) = {
            let st = self.state.read();
            (st.imei.clone(), st.computer_name.clone())
        };
        let now_ms = Utc::now().timestamp_millis();
        let payload = json!({
            "language": language.code(),
            "client_time": now_ms / 1000,
            "imei": imei,
            "computer_name": comp,
            "logged_uids": "",
            "self_g": 0,
            "qr_form": 0,
        });
        let inner = self
            .auth_signed_get("reqqr", "/api/login/reqqr", &payload)
            .await?;
        if inner["error_code"].as_i64().unwrap_or(-1) != 0 {
            bail!(
                "reqqr failed: {} ({})",
                inner["error_message"],
                inner["error_code"]
            );
        }
        Ok(parse_qr_session(&inner["data"]))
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
                    if is_cancelled() {
                        bail!("QR login cancelled");
                    }
                    let uid = json_val_to_string(&data["uid"]);
                    let dkey = data["dkey"].as_str().map(|s| s.to_string());
                    let zpw_sek = data["zpw_sek"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                    if !zpw_sek.is_empty() {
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
        let (imei, comp) = {
            let st = self.state.read();
            (st.imei.clone(), st.computer_name.clone())
        };
        let now_ms = Utc::now().timestamp_millis();
        let payload = json!({
            "client_time": now_ms / 1000,
            "imei": imei,
            "computer_name": comp,
        });
        self.auth_signed_get("getcaptcha", "/api/login/getCaptcha", &payload)
            .await
    }

    /// `POST /api/login/loginByPasswv2` (with exact PasswordCipher + ParamsEncryptor + 19000 fallback).
    pub async fn login_password_v2(
        &self,
        phone: &str,
        password: &str,
        captcha_token: &str,
        captcha_answer: &str,
        iso_country: &str,
        language: Language,
    ) -> Result<Value> {
        let (imei, comp) = {
            let st = self.state.read();
            (st.imei.clone(), st.computer_name.clone())
        };
        let pw_cipher = PasswordCipher::new(phone, &imei)?;
        let enc_pw = pw_cipher.encrypt_password(password)?;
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
        let parsed = self
            .auth_signed_post("loginbypasswv2", "/api/login/loginByPasswv2", &payload)
            .await?;
        if parsed["error_code"].as_i64() == Some(0) {
            if let Some(sek) = parsed["data"]["zpw_sek"].as_str() {
                self.set_app_cookie(sek);
            }
        }
        Ok(parsed)
    }

    /// `GET /api/login/getLoginInfo` — retrieves `zpw_enk` (AES cipher key), `zpw_ws`, `send2me_id`, and `zpw_service_map_v3`.
    pub async fn get_login_info(
        &self,
        language: Language,
        confirm_hint: Option<&QrConfirmData>,
    ) -> Result<LoginSession> {
        let (imei, comp, domain, existing_endpoints, existing_sek) = {
            let st = self.state.read();
            (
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
        let payload = json!({
            "imei": imei,
            "computer_name": comp,
            "language": language.code(),
            "ts": now_ms,
        });
        let inner = self
            .auth_signed_get("getlogininfo", "/api/login/getLoginInfo", &payload)
            .await?;
        if inner["error_code"].as_i64().unwrap_or(-1) != 0 {
            bail!(
                "getLoginInfo failed ({}): {}",
                inner["error_code"],
                inner["error_message"]
            );
        }
        let d = &inner["data"];

        let send2me_id = json_val_to_string(&d["send2me_id"]);
        let mut uid = json_val_to_string(&d["uid"]);
        if uid.is_empty() && !send2me_id.is_empty() {
            uid = send2me_id.clone();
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

        let zpw_sek = d["zpw_sek"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .or_else(|| {
                confirm_hint
                    .map(|h| h.zpw_sek.clone())
                    .filter(|s| !s.is_empty())
            })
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

        if !send2me_id.is_empty() {
            self.state.write().send2me_id = Some(send2me_id);
        }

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
        self.call_encrypted_get_with_extra_query(domain, path, payload, &[])
            .await
    }

    pub async fn call_encrypted_get_with_extra_query(
        &self,
        domain: ServiceDomain,
        path: &str,
        payload: &Value,
        extra_query: &[(&str, &str)],
    ) -> Result<Value> {
        self.call_encrypted_get_with_extra_query_and_headers(
            domain,
            path,
            payload,
            extra_query,
            &[],
        )
        .await
    }

    fn build_query_for_attempt(&self, extra_query: &[(&str, &str)], attempt: usize) -> String {
        let mut query = self.common_query();
        let mut saw_nretry = false;
        for (k, v) in extra_query {
            let eff_val: std::borrow::Cow<'_, str> = if *k == "nretry" {
                saw_nretry = true;
                let base = v.parse::<usize>().unwrap_or(0);
                std::borrow::Cow::Owned((base + attempt).to_string())
            } else {
                std::borrow::Cow::Borrowed(*v)
            };
            query.push('&');
            query.push_str(&urlencoding::encode(k));
            query.push('=');
            query.push_str(&urlencoding::encode(&eff_val));
        }
        if attempt > 0 && !saw_nretry {
            query.push_str("&nretry=");
            query.push_str(&attempt.to_string());
        }
        query
    }

    pub(crate) async fn call_encrypted_get_with_extra_query_and_headers(
        &self,
        domain: ServiceDomain,
        path: &str,
        payload: &Value,
        extra_query: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
    ) -> Result<Value> {
        let enc_params = self.encode_sek(payload)?;
        self.send_encrypted_get_with_failover(
            domain,
            path,
            &enc_params,
            extra_query,
            extra_headers,
        )
        .await
    }

    pub(crate) async fn call_encrypted_get_empty_params(
        &self,
        domain: ServiceDomain,
        path: &str,
    ) -> Result<Value> {
        let enc_params = self.encode_sek_str("")?;
        self.send_encrypted_get_with_failover(domain, path, &enc_params, &[], &[])
            .await
    }

    async fn send_encrypted_get_with_failover(
        &self,
        domain: ServiceDomain,
        path: &str,
        enc_params: &str,
        extra_query: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
    ) -> Result<Value> {
        let mut hosts = self.state.read().endpoints.hosts_for(domain);
        hosts.truncate(4);
        if hosts.is_empty() {
            bail!("GET {path} has no configured host for {domain:?}");
        }
        let max_attempts = hosts.len();
        let encoded_params = urlencoding::encode(enc_params);
        let mut last_err: Option<reqwest::Error> = None;

        for (attempt, host) in hosts.iter().enumerate() {
            let query = self.build_query_for_attempt(extra_query, attempt);
            let url = format!("{host}{path}?{query}&params={encoded_params}");
            let mut req = self.http.get(&url);
            for (k, v) in extra_headers {
                if k.eq_ignore_ascii_case("nretry") {
                    let base = v.parse::<usize>().unwrap_or(0);
                    req = req.header(*k, (base + attempt).to_string());
                } else {
                    req = req.header(*k, *v);
                }
            }
            match req.send().await {
                Ok(resp) => {
                    if resp.status().is_server_error() && attempt + 1 < max_attempts {
                        warn!(
                            "HTTP {} on GET {url} (attempt {}); failing over",
                            resp.status(),
                            attempt + 1
                        );
                        continue;
                    }
                    return self.parse_json_response(path, resp).await;
                }
                Err(err) => {
                    let transient = err.is_connect() || err.is_timeout() || err.is_request();
                    if !transient || attempt + 1 >= max_attempts {
                        return Err(err.into());
                    }
                    warn!(
                        "Transient GET error on {url} (attempt {}): {err}; failing over",
                        attempt + 1
                    );
                    last_err = Some(err);
                }
            }
        }
        Err(last_err
            .map(anyhow::Error::from)
            .unwrap_or_else(|| anyhow!("GET {path} exhausted retry candidates")))
    }

    pub(crate) async fn call_raw_get(
        &self,
        domain: ServiceDomain,
        path: &str,
        extra_query: &[(&str, &str)],
    ) -> Result<Value> {
        let base = self.state.read().endpoints.url_for(domain, path);
        let mut url = format!("{base}?{}", self.common_query());
        for (k, v) in extra_query {
            url.push('&');
            url.push_str(&urlencoding::encode(k));
            url.push('=');
            url.push_str(&urlencoding::encode(v));
        }
        let resp = self.http.get(&url).send().await?;
        self.parse_json_response(path, resp).await
    }

    pub async fn call_encrypted_post(
        &self,
        domain: ServiceDomain,
        path: &str,
        payload: &Value,
    ) -> Result<Value> {
        self.call_encrypted_post_with_extra_query(domain, path, payload, &[])
            .await
    }

    pub async fn call_encrypted_post_with_extra_query(
        &self,
        domain: ServiceDomain,
        path: &str,
        payload: &Value,
        extra_query: &[(&str, &str)],
    ) -> Result<Value> {
        let enc_params = self.encode_sek(payload)?;
        let mut hosts = self.state.read().endpoints.hosts_for(domain);
        hosts.truncate(4);
        if hosts.is_empty() {
            bail!("POST {path} has no configured host for {domain:?}");
        }
        let body = format!("params={}", urlencoding::encode(&enc_params));
        let max_attempts = hosts.len();
        let mut last_err: Option<reqwest::Error> = None;

        for (attempt, host) in hosts.iter().enumerate() {
            let query = self.build_query_for_attempt(extra_query, attempt);
            let url = format!("{host}{path}?{query}");
            match self
                .http
                .post(&url)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(body.clone())
                .send()
                .await
            {
                Ok(resp) => {
                    if resp.status().is_server_error() && attempt + 1 < max_attempts {
                        warn!(
                            "HTTP {} on POST {url} (attempt {}); failing over",
                            resp.status(),
                            attempt + 1
                        );
                        continue;
                    }
                    return self.parse_json_response(path, resp).await;
                }
                Err(err) => {
                    let transient = err.is_connect() || err.is_timeout() || err.is_request();
                    if !transient || attempt + 1 >= max_attempts {
                        return Err(err.into());
                    }
                    warn!(
                        "Transient POST error on {url} (attempt {}): {err}; failing over",
                        attempt + 1
                    );
                    last_err = Some(err);
                }
            }
        }
        Err(last_err
            .map(anyhow::Error::from)
            .unwrap_or_else(|| anyhow!("POST {path} exhausted retry candidates")))
    }

    pub(crate) async fn call_encrypted_post_query(
        &self,
        domain: ServiceDomain,
        path: &str,
        payload: &Value,
        extra_query: &[(&str, &str)],
    ) -> Result<Value> {
        let enc_params = self.encode_sek(payload)?;
        let mut hosts = self.state.read().endpoints.hosts_for(domain);
        hosts.truncate(4);
        if hosts.is_empty() {
            bail!("POST {path} has no configured host for {domain:?}");
        }
        let encoded_params = urlencoding::encode(&enc_params);
        let max_attempts = hosts.len();
        let mut last_err: Option<reqwest::Error> = None;

        for (attempt, host) in hosts.iter().enumerate() {
            let query = self.build_query_for_attempt(extra_query, attempt);
            let url = format!("{host}{path}?{query}&params={encoded_params}");
            match self
                .http
                .post(&url)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .send()
                .await
            {
                Ok(resp) => {
                    if resp.status().is_server_error() && attempt + 1 < max_attempts {
                        warn!(
                            "HTTP {} on POST {url} (attempt {}); failing over",
                            resp.status(),
                            attempt + 1
                        );
                        continue;
                    }
                    return self.parse_json_response(path, resp).await;
                }
                Err(err) => {
                    let transient = err.is_connect() || err.is_timeout() || err.is_request();
                    if !transient || attempt + 1 >= max_attempts {
                        return Err(err.into());
                    }
                    warn!(
                        "Transient POST query error on {url} (attempt {}): {err}; failing over",
                        attempt + 1
                    );
                    last_err = Some(err);
                }
            }
        }
        Err(last_err
            .map(anyhow::Error::from)
            .unwrap_or_else(|| anyhow!("POST {path} exhausted retry candidates")))
    }

    pub async fn download_bytes(&self, url: &str) -> Result<Vec<u8>> {
        let resp = self.http_cdn.get(url).send().await?;
        let status = resp.status();
        if !status.is_success() {
            bail!("download_bytes failed with HTTP {status} for {url}");
        }
        Ok(resp.bytes().await?.to_vec())
    }

    pub async fn get_me(&self) -> Result<Value> {
        let os_str = client_type::OS_CODE_LINUX.to_string();
        self.call_encrypted_get_with_extra_query(
            ServiceDomain::Profile,
            "/api/social/profile/me",
            &json!({ "avatar_size": limits::AVATAR_SIZE, "imei": self.imei() }),
            &[("os", &os_str)],
        )
        .await
    }

    pub async fn get_profile_me_v2(&self) -> Result<Value> {
        let os_str = client_type::OS_CODE_LINUX.to_string();
        self.call_encrypted_get_with_extra_query(
            ServiceDomain::Profile,
            "/api/social/profile/me-v2",
            &json!({ "avatar_size": limits::AVATAR_SIZE, "imei": self.imei() }),
            &[("os", &os_str)],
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
        self.call_raw_get(ServiceDomain::Group, "/api/group/getlg/v4", &[])
            .await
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
        self.send_text_with_options(conv_id, is_group, message, client_id, 0, 0)
            .await
    }

    pub async fn send_text_with_ttl(
        &self,
        conv_id: &str,
        is_group: bool,
        message: &str,
        client_id: i64,
        ttl: i64,
    ) -> Result<Value> {
        self.send_text_with_options(conv_id, is_group, message, client_id, ttl, 0)
            .await
    }

    pub async fn send_text_with_options(
        &self,
        conv_id: &str,
        is_group: bool,
        message: &str,
        client_id: i64,
        ttl: i64,
        visibility: i32,
    ) -> Result<Value> {
        if is_group {
            let grid = conv_id.trim_start_matches(limits::GROUPID_PREFIX);
            self.call_encrypted_post_with_extra_query(
                ServiceDomain::Group,
                "/api/group/sendmsg",
                &json!({
                    "message": message,
                    "clientId": client_id,
                    "grid": grid,
                    "visibility": visibility,
                    "ttl": ttl,
                    "imei": self.imei()
                }),
                &[("nretry", "0")],
            )
            .await
        } else {
            self.call_encrypted_post_with_extra_query(
                ServiceDomain::Chat,
                "/api/message/sms",
                &json!({
                    "message": message,
                    "clientId": client_id,
                    "toid": conv_id,
                    "ttl": ttl,
                    "imei": self.imei()
                }),
                &[("nretry", "0")],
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
        self.send_quote_with_visibility(conv_id, is_group, message, quote, client_id, 0)
            .await
    }

    pub async fn send_quote_with_visibility(
        &self,
        conv_id: &str,
        is_group: bool,
        message: &str,
        quote: &QuoteRef,
        client_id: i64,
        visibility: i32,
    ) -> Result<Value> {
        let qmsg_type = cli_msg_type::from_msg_type(quote.msg_type);
        let mut body = json!({
            "message": message,
            "clientId": client_id,
            "qmsgOwner": quote.from_uid,
            "qmsgId": quote.msg_id,
            "qmsgCliId": quote.cli_msg_id,
            "qmsgType": qmsg_type,
            "qmsgTs": quote.ts_ms,
            "qmsg": quote.preview,
            "qmsgTTL": 0,
            "ttl": 0,
            "imei": self.imei(),
        });
        if quote.msg_type != msg_type::TEXT {
            body["qmsgAttach"] = json!("{}");
        }
        if is_group {
            body["grid"] = json!(conv_id.trim_start_matches(limits::GROUPID_PREFIX));
            body["visibility"] = json!(visibility);
            body["language"] = json!("vi");
            self.call_encrypted_post_with_extra_query(
                ServiceDomain::Group,
                "/api/group/quote",
                &body,
                &[("nretry", "0")],
            )
            .await
        } else {
            body["toid"] = json!(conv_id);
            self.call_encrypted_post_with_extra_query(
                ServiceDomain::Chat,
                "/api/message/quote",
                &body,
                &[("nretry", "0")],
            )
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
        let cli_msg_id_i64 = cli_msg_id.parse::<i64>().unwrap_or(0);
        let (canon_icon, r_type) = canonical_reaction(r_icon);
        let client_id = Utc::now().timestamp_millis();
        self.send_reaction_detailed(
            conv_id,
            is_group,
            msg_id,
            cli_msg_id_i64,
            1,
            canon_icon,
            r_type,
            client_id,
        )
        .await
    }

    pub async fn send_reaction_for_msg(
        &self,
        conv_id: &str,
        is_group: bool,
        msg_id: &str,
        cli_msg_id: &str,
        msg_type: i32,
        r_icon: &str,
    ) -> Result<Value> {
        let cli_msg_id_i64 = cli_msg_id.parse::<i64>().unwrap_or(0);
        let cli_mt = cli_msg_type::from_msg_type(msg_type);
        let (canon_icon, r_type) = canonical_reaction(r_icon);
        let client_id = Utc::now().timestamp_millis();
        self.send_reaction_detailed(
            conv_id,
            is_group,
            msg_id,
            cli_msg_id_i64,
            cli_mt,
            canon_icon,
            r_type,
            client_id,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_reaction_detailed(
        &self,
        conv_id: &str,
        is_group: bool,
        msg_id: &str,
        cli_msg_id_i64: i64,
        msg_type: i32,
        r_icon: &str,
        r_type: i32,
        client_id: i64,
    ) -> Result<Value> {
        let inner_msg = serde_json::to_string(&json!({
            "rMsg": [{
                "gMsgID": msg_id,
                "cMsgID": cli_msg_id_i64,
                "msgType": msg_type,
            }],
            "rIcon": r_icon,
            "rType": r_type,
            "source": 6,
        }))?;
        let react_list = json!([{
            "message": inner_msg,
            "clientId": client_id,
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
        self.send_sticker_with_visibility(
            conv_id,
            is_group,
            sticker_id,
            cate_id,
            sticker_type,
            client_id,
            0,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_sticker_with_visibility(
        &self,
        conv_id: &str,
        is_group: bool,
        sticker_id: i32,
        cate_id: i32,
        sticker_type: i32,
        client_id: i64,
        visibility: i32,
    ) -> Result<Value> {
        let mut body = json!({
            "stickerId": sticker_id,
            "cateId": cate_id,
            "type": sticker_type,
            "clientId": client_id,
            "ttl": 0,
            "imei": self.imei(),
        });
        if is_group {
            body["grid"] = json!(conv_id.trim_start_matches(limits::GROUPID_PREFIX));
            body["visibility"] = json!(visibility);
            self.call_encrypted_post_with_extra_query(
                ServiceDomain::Group,
                "/api/group/sticker",
                &body,
                &[("nretry", "0")],
            )
            .await
        } else {
            body["toid"] = json!(conv_id);
            self.call_encrypted_post_with_extra_query(
                ServiceDomain::Chat,
                "/api/message/sticker",
                &body,
                &[("nretry", "0")],
            )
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
        self.parse_json_response(path, resp).await
    }

    pub async fn create_poll(
        &self,
        group_id: &str,
        question: &str,
        options: &[String],
        allow_multi: bool,
        anonymous: bool,
    ) -> Result<Value> {
        self.create_poll_ex(
            group_id,
            question,
            options,
            allow_multi,
            true,
            anonymous,
            anonymous,
            0,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_poll_ex(
        &self,
        group_id: &str,
        question: &str,
        options: &[String],
        allow_multi: bool,
        allow_add_new_option: bool,
        is_anonymous: bool,
        is_hide_vote_preview: bool,
        expired_time: i64,
        pin_act: bool,
    ) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::GroupPoll,
            "/api/poll/create",
            &json!({
                "group_id": group_id.trim_start_matches(limits::GROUPID_PREFIX),
                "question": question,
                "options": options,
                "allow_multi_choices": allow_multi,
                "allow_add_new_option": allow_add_new_option,
                "is_anonymous": is_anonymous,
                "is_hide_vote_preview": is_hide_vote_preview,
                "poll_type": 0,
                "expired_time": expired_time,
                "pinAct": pin_act,
                "src": 0,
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
                "content": title,
                "description": description,
                "assignees": serde_json::to_string(assignees)?,
                "dueDate": due_ms.unwrap_or(-1),
                "extra": "{}",
                "dateDefaultType": 0,
                "status": 0,
                "watchers": "[]",
                "schedule": "",
                "src": -1,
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

    fn build_logout_url(&self, base: &str, imei: &str, comp: &str) -> String {
        let now_secs = Utc::now().timestamp();
        format!(
            "{base}?{}&time={now_secs}&client_version={}&type={}&imei={}&computer_name={}",
            self.common_query(),
            client_type::CLIENT_VERSION,
            client_type::API_TYPE_DESKTOP,
            urlencoding::encode(imei),
            urlencoding::encode(comp),
        )
    }

    pub fn prepare_detached_logout(&self) -> Option<DetachedLogout> {
        let (base, imei, comp, domain, proxy_url, cookie_header) = {
            let st = self.state.read();
            let ck = st
                .cookies_map
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            if ck.is_empty() && st.zpw_sek.is_none() {
                return None;
            }
            let cookie_header = if !ck.is_empty() {
                ck
            } else {
                format!("zpw_sek={}", st.zpw_sek.as_deref().unwrap_or_default())
            };
            (
                st.endpoints.url_for(ServiceDomain::Auth, "/api/login/logOut"),
                st.imei.clone(),
                st.computer_name.clone(),
                st.endpoints.base_domain.clone(),
                st.proxy_url.clone(),
                cookie_header,
            )
        };
        let url = self.build_logout_url(&base, &imei, &comp);
        Some(DetachedLogout {
            url,
            cookie_header,
            domain,
            proxy_url,
        })
    }

    pub async fn send_detached_logout(&self, req: DetachedLogout) -> Result<Value> {
        let mut headers = HeaderMap::new();
        headers.insert(USER_AGENT, HeaderValue::from_static(client_type::USER_AGENT));
        let origin = format!("https://chat.{}", req.domain);
        if let Ok(v) = HeaderValue::from_str(&origin) {
            headers.insert(ORIGIN, v);
        }
        if let Ok(v) = HeaderValue::from_str(&format!("{origin}/")) {
            headers.insert(REFERER, v);
        }
        if let Ok(v) = HeaderValue::from_str(&req.cookie_header) {
            headers.insert(COOKIE, v);
        }
        let mut builder = Client::builder()
            .default_headers(headers)
            .timeout(Duration::from_secs(15));
        if !req.proxy_url.is_empty() {
            let proxy = reqwest::Proxy::all(&req.proxy_url)
                .with_context(|| format!("invalid proxy URL '{}'", req.proxy_url))?;
            builder = builder.proxy(proxy);
        }
        let http = builder.build().context("build detached logout client")?;
        let resp = http.get(&req.url).send().await?;
        Ok(resp.json().await.unwrap_or(Value::Null))
    }

    pub async fn logout(&self) -> Result<Value> {
        let (base, imei, comp) = {
            let st = self.state.read();
            (
                st.endpoints.url_for(ServiceDomain::Auth, "/api/login/logOut"),
                st.imei.clone(),
                st.computer_name.clone(),
            )
        };
        let url = self.build_logout_url(&base, &imei, &comp);
        let resp = self.http.get(&url).send().await?;
        self.record_response_cookies(&resp);
        let val = resp.json().await.unwrap_or(Value::Null);
        self.clear_session();
        Ok(val)
    }

    /// Logout via active `GET /api/login/logOut` (`ServiceDomain::Auth`) + local credential & cookie clear.
    /// Avoids retired `/api/v2/login/logOut` (HTTP 404).
    pub async fn logout_v2(&self, _language: Language, _comp_id: Option<&str>) -> Result<Value> {
        self.logout().await
    }
}
