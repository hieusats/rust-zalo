pub mod api_methods;
pub mod client;
pub mod loopback;
pub mod socket;

pub use api_methods::*;
pub use client::*;
pub use loopback::*;
pub use socket::*;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use zalo_protocol::constants::signal_cmd;
    use zalo_protocol::frame::WireFrame;
    use zalo_protocol::models::RealtimeEvent;

    #[tokio::test]
    async fn test_websocket_encrypted_end_to_end_loopback() {
        let (ws_url, server_task) = loopback::start_loopback_zalo_ws().await.unwrap();
        let (handle, mut rx) = socket::spawn_socket_engine(socket::SocketConfig {
            ws_urls: vec![ws_url],
            cookie_header: "zpw_sek=test".into(),
            domain: "zalo.me".into(),
            ping_interval_secs: 60,
            max_retries: Some(1),
        });

        let mut got_auth = false;
        let mut got_msg = false;
        let mut got_pong = false;

        let deadline = tokio::time::sleep(Duration::from_secs(5));
        tokio::pin!(deadline);

        loop {
            tokio::select! {
                _ = &mut deadline => break,
                Some(ev) = rx.recv() => {
                    match ev {
                        RealtimeEvent::Authenticated { uid, cipher_key_present } => {
                            assert_eq!(uid, "loopback_uid_99");
                            assert!(cipher_key_present);
                            got_auth = true;
                            handle.send_frame(WireFrame::new(signal_cmd::PING, serde_json::json!({"eventId": 123}))).unwrap();
                        }
                        RealtimeEvent::IncomingMessage(m) => {
                            assert_eq!(m.msg_id, "ws_live_001");
                            assert!(m.content.contains("AES-GCM + Zlib"));
                            got_msg = true;
                        }
                        RealtimeEvent::Pong { .. } => {
                            got_pong = true;
                        }
                        _ => {}
                    }
                    if got_auth && got_msg {
                        break;
                    }
                }
            }
        }

        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(1), server_task).await;
        assert!(got_auth, "expected AUTHEN with cipherKey");
        assert!(got_msg, "expected AES-GCM+zlib decrypted PUSH_MSG_1_1");
        let _ = got_pong;
    }

    /// Repro test matching exact live qr.id.zalo.me behavior:
    /// `poll_qr_status` receives HTTP 408 with Content-Length: 0 on attempt 1,
    /// then HTTP 200 JSON on attempt 2.
    #[tokio::test]
    async fn test_repro_qr_poll_survives_http_408_empty_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Request 1: exact live qr.id.zalo.me HTTP 408 empty body
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = s1.read(&mut buf).await;
            let _ = s1
                .write_all(b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            drop(s1);

            // Request 2: user scanned QR!
            let (mut s2, _) = listener.accept().await.unwrap();
            let _ = s2.read(&mut buf).await;
            let body = r#"{"error_code":0,"error_message":"Successful.","data":{"display_name":"Hieu","avatar":"https://ava.zalo.me/1.jpg"}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s2.write_all(resp.as_bytes()).await;
        });

        let client = ZaloApiClient::new("zalo.me", "test-imei".into(), "Linux".into()).unwrap();
        let url = format!("http://{addr}/polling/qr/waiting?src=pc&code=TEST");
        let res = client.poll_qr_status(&url, 5).await;
        server.abort();
        assert!(
            res.is_ok() && res.as_ref().unwrap()["error_code"].as_i64() == Some(0),
            "REPRO: QR polling failed on HTTP 408 empty body: {res:?}"
        );
    }

    /// Full end-to-end Zalo PC 26.11.12 QR login test:
    /// reqqr -> chk_wait_scan (&lang=vi, HTTP 408 -> -20 multi-layer QR renew -> HTTP 200 scanned)
    /// -> chk_wait_cfirm (HTTP 408 -> HTTP 200 with zpw_sek cookie in JSON & numeric uid)
    /// -> getLoginInfo (asserts Cookie: zpw_sek=... sent, returns zpw_enk AES key)
    /// -> get_me (asserts Cookie: zpw_sek=... AND zpw_enk AES encryption/unwrapped decryption).
    #[tokio::test]
    async fn test_full_qr_login_lifecycle_408_renew_confirm_cookie_zpw_enk_and_get_me() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        use std::collections::HashMap;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use zalo_protocol::crypto::{aes_cbc_encrypt_bytes, md5_hex, ZpwSekCipher};
        use zalo_protocol::endpoints::ServiceEndpoints;
        use zalo_protocol::models::Language;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_http = format!("http://{addr}");
        let expected_sek = "LIVE_COOKIE_TOKEN_ZPW_SEK_12345";
        let expected_enk = B64.encode([0x42u8; 32]);
        let enk_for_server = expected_enk.clone();
        let base_for_server = base_http.clone();

        fn derive_params_enc_key(zcid: &str, zcid_ext: &str) -> String {
            let md5_ext = md5_hex(zcid_ext.as_bytes()).to_uppercase();
            let even_md5: Vec<char> = md5_ext.chars().step_by(2).collect();
            let even_zcid: Vec<char> = zcid.chars().step_by(2).collect();
            let mut odd_zcid: Vec<char> = zcid.chars().skip(1).step_by(2).collect();
            odd_zcid.reverse();
            let mut key = String::with_capacity(32);
            key.extend(&even_md5[..8]);
            key.extend(&even_zcid[..12]);
            key.extend(&odd_zcid[..12]);
            key
        }

        fn parse_query(path_and_q: &str) -> HashMap<String, String> {
            let mut map = HashMap::new();
            if let Some((_, q)) = path_and_q.split_once('?') {
                for pair in q.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        let dec = urlencoding::decode(v).map(|c| c.into_owned()).unwrap_or_else(|_| v.to_string());
                        map.insert(k.to_string(), dec);
                    }
                }
            }
            map
        }

        let server = tokio::spawn(async move {
            let mut wait1_hits = 0u32;
            let mut cfirm_hits = 0u32;

            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("");
                let target = first_line.split_whitespace().nth(1).unwrap_or("");
                let path = target.split('?').next().unwrap_or("");
                let q = parse_query(target);
                let cookie_line = req_str
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                    .unwrap_or("");

                let (status, body) = match path {
                    "/api/login/reqqr" => {
                        let key = derive_params_enc_key(&q["zcid"], &q["zcid_ext"]);
                        let inner = serde_json::json!({
                            "error_code": 0,
                            "error_message": "Successful.",
                            "data": {
                                "qr_timeout": 180,
                                "qr_retry": 3,
                                "token_id": "zaloqr:v2_TEST1",
                                "base64_qr": "iVBORw0KGgo=",
                                "chk_wait_scan": format!("{base_for_server}/polling/qr/waiting1?src=pc&code=C1"),
                                "chk_wait_cfirm": format!("{base_for_server}/polling/qr/cfirm1?src=pc&code=C1"),
                            }
                        });
                        let ct = aes_cbc_encrypt_bytes(key.as_bytes(), &[0u8; 16], inner.to_string().as_bytes()).unwrap();
                        let outer = serde_json::json!({
                            "error_code": 0,
                            "error_message": "Successful.",
                            "data": B64.encode(ct),
                        });
                        ("200 OK", outer.to_string())
                    }
                    "/polling/qr/waiting1" => {
                        assert_eq!(q.get("lang").map(|s| s.as_str()), Some("vi"), "chk_wait_scan must include &lang=vi");
                        wait1_hits += 1;
                        if wait1_hits == 1 {
                            ("408 Request Timeout", String::new())
                        } else {
                            let body = serde_json::json!({
                                "error_code": -20,
                                "error_message": "Renew QR",
                                "data": {
                                    "qr_timeout": 180,
                                    "qr_retry": 3,
                                    "token_id": "zaloqr:v2_TEST2",
                                    "base64_qr": "iVBORw0KGgo=",
                                    "chk_wait_scan": format!("{base_for_server}/polling/qr/waiting2?src=pc&code=C2"),
                                    "chk_wait_cfirm": format!("{base_for_server}/polling/qr/cfirm2?src=pc&code=C2"),
                                }
                            });
                            ("200 OK", body.to_string())
                        }
                    }
                    "/polling/qr/waiting2" => {
                        assert_eq!(q.get("lang").map(|s| s.as_str()), Some("vi"));
                        let body = serde_json::json!({
                            "error_code": 0,
                            "error_message": "Successful.",
                            "data": {
                                "display_name": "Hiếu Nguyễn",
                                "avatar": "https://ava.zalo.me/hieu.jpg"
                            }
                        });
                        ("200 OK", body.to_string())
                    }
                    "/polling/qr/cfirm2" => {
                        cfirm_hits += 1;
                        if cfirm_hits == 1 {
                            ("408 Request Timeout", String::new())
                        } else {
                            // Exact real Zalo response: zpw_sek in JSON body, numeric uid, NO Set-Cookie header!
                            let body = serde_json::json!({
                                "error_code": 0,
                                "error_message": "Successful.",
                                "data": {
                                    "uid": 99887766,
                                    "dkey": "dkey_real_01",
                                    "zpw_sek": expected_sek,
                                    "profile": {
                                        "phonenum": "+84901234567"
                                    }
                                }
                            });
                            ("200 OK", body.to_string())
                        }
                    }
                    "/api/login/getLoginInfo" => {
                        let key = derive_params_enc_key(&q["zcid"], &q["zcid_ext"]);
                        let inner = if cookie_line.contains(&format!("zpw_sek={expected_sek}")) {
                            serde_json::json!({
                                "error_code": 0,
                                "error_message": "Successful.",
                                "data": {
                                    "uid": 99887766,
                                    "zpw_enk": enk_for_server,
                                    "dkey": "dkey_real_01",
                                    "zpw_ws": ["wss://ws1.zalo.me/ws"],
                                    "zpw_service_map_v3": {
                                        "profile": [base_for_server.clone()]
                                    }
                                }
                            })
                        } else {
                            serde_json::json!({
                                "error_code": 102,
                                "error_message": "The session key was improperly submitted",
                                "data": null
                            })
                        };
                        let ct = aes_cbc_encrypt_bytes(key.as_bytes(), &[0u8; 16], inner.to_string().as_bytes()).unwrap();
                        let outer = serde_json::json!({
                            "error_code": 0,
                            "error_message": "Successful.",
                            "data": B64.encode(ct),
                        });
                        ("200 OK", outer.to_string())
                    }
                    "/api/social/profile/me" => {
                        assert!(
                            cookie_line.contains(&format!("zpw_sek={expected_sek}")),
                            "getMe must send zpw_sek cookie! got: {cookie_line}"
                        );
                        let cipher = ZpwSekCipher::from_base64(&enk_for_server).unwrap();
                        let req_plain = cipher.decode_aes(&q["params"]).expect("params encrypted with zpw_enk");
                        assert!(req_plain.contains("avatar_size"));
                        let inner = serde_json::json!({
                            "error_code": 0,
                            "error_message": "Successful.",
                            "data": {
                                "userId": "99887766",
                                "displayName": "Hiếu Nguyễn Live",
                                "phoneNumber": "+84901234567"
                            }
                        });
                        let enc_resp = cipher.encode_aes(&inner.to_string()).unwrap();
                        let outer = serde_json::json!({
                            "error_code": 0,
                            "error_message": "Successful.",
                            "data": enc_resp
                        });
                        ("200 OK", outer.to_string())
                    }
                    other => ("404 Not Found", format!(r#"{{"error_code":404,"path":"{other}"}}"#)),
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = ZaloApiClient::new("zalo.me", "test-imei-qr".into(), "Linux".into()).unwrap();
        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        ep.auth = base_http.clone();
        ep.profile = base_http.clone();
        client.override_endpoints(ep);

        // 1. Request QR
        let qr1 = client.request_qr(Language::Vietnamese).await.unwrap();
        assert_eq!(qr1.token_id, "zaloqr:v2_TEST1");

        // 2. Phase A: wait_for_qr_scan survives 408 -> gets -20 RenewQr -> scans on 2nd QR!
        let r1 = client.wait_for_qr_scan(&qr1, Language::Vietnamese, || false).await.unwrap();
        let qr2 = match r1 {
            QrScanResult::RenewQr(q) => q,
            other => panic!("expected RenewQr(-20), got {other:?}"),
        };
        assert_eq!(qr2.token_id, "zaloqr:v2_TEST2");

        let r2 = client.wait_for_qr_scan(&qr2, Language::Vietnamese, || false).await.unwrap();
        let (scanned_name, scanned_avatar) = match r2 {
            QrScanResult::Scanned { display_name, avatar, .. } => (display_name, avatar),
            other => panic!("expected Scanned, got {other:?}"),
        };
        assert_eq!(scanned_name, "Hiếu Nguyễn");

        // 3. Phase B: wait_for_qr_confirm survives 408 -> gets zpw_sek cookie in JSON and injects it!
        let mut confirm = client.wait_for_qr_confirm(&qr2, || false).await.unwrap();
        confirm.display_name = Some(scanned_name);
        confirm.avatar = Some(scanned_avatar);
        assert_eq!(confirm.uid, "99887766");
        assert_eq!(confirm.zpw_sek, expected_sek);

        // 4. Phase C: get_login_info sends Cookie: zpw_sek=... and parses zpw_enk!
        let session = client.get_login_info(Language::Vietnamese, Some(&confirm)).await.unwrap();
        assert_eq!(session.uid, "99887766");
        assert_eq!(session.zpw_sek, expected_sek);
        assert_eq!(session.zpw_enk, expected_enk);
        assert_eq!(session.profile.display_name, "Hiếu Nguyễn");
        assert_eq!(session.profile.phone, "+84901234567");
        assert!(client.cookie_header_for_ws().contains(&format!("zpw_sek={expected_sek}")));

        // 5. Post-login authenticated API call (`get_me`) using BOTH zpw_sek cookie & zpw_enk AES cipher!
        let me = client.get_me().await.unwrap();
        assert_eq!(me["error_code"].as_i64(), Some(0));
        assert_eq!(me["data"]["userId"].as_str(), Some("99887766"));
        assert_eq!(me["data"]["displayName"].as_str(), Some("Hiếu Nguyễn Live"));

        let _ = tokio::time::timeout(Duration::from_secs(1), server).await;
    }

    /// Repro test matching exact CPUI main-thread crash after QR login:
    /// verifies `spawn_socket_engine_on(rt.handle(), ...)` safely spawns from a non-Tokio UI thread
    /// and delivers realtime events without panicking ("there is no reactor running").
    #[test]
    fn test_repro_spawn_socket_engine_from_non_tokio_ui_thread() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (ws_handle, mut rx) = socket::spawn_socket_engine_on(
            rt.handle(),
            socket::SocketConfig {
                ws_urls: vec![],
                cookie_header: "zpw_sek=test".into(),
                domain: "zalo.me".into(),
                ping_interval_secs: 60,
                max_retries: Some(0),
            },
        );
        let ev = rt.block_on(async { tokio::time::timeout(Duration::from_secs(2), rx.recv()).await });
        ws_handle.shutdown();
        assert!(
            matches!(ev, Ok(Some(RealtimeEvent::Disconnected { .. }))),
            "expected clean Disconnected event from spawned socket task, got {ev:?}"
        );
    }

    /// Verify `wss://` TLS connector via `tokio-tungstenite` + `rustls` initializes cleanly
    /// without panicking (e.g. missing CryptoProvider) when connecting to a TLS WebSocket endpoint.
    #[test]
    fn test_wss_tls_handshake_does_not_panic_from_non_tokio_thread() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (ws_handle, mut rx) = socket::spawn_socket_engine_on(
            rt.handle(),
            socket::SocketConfig {
                ws_urls: vec!["wss://wpa.zalo.me/ws".into()],
                cookie_header: "zpw_sek=test".into(),
                domain: "zalo.me".into(),
                ping_interval_secs: 60,
                max_retries: Some(0),
            },
        );
        // Should cleanly emit Connected or Disconnected (HTTP error) — NEVER panic in rustls/tokio!
        let ev = rt.block_on(async { tokio::time::timeout(Duration::from_secs(5), rx.recv()).await });
        ws_handle.shutdown();
        assert!(
            matches!(
                ev,
                Ok(Some(RealtimeEvent::Connected { .. }))
                    | Ok(Some(RealtimeEvent::Disconnected { .. }))
            ),
            "expected clean TLS WS lifecycle event without panic, got {ev:?}"
        );
    }

    async fn read_full_http_request(
        sock: &mut tokio::net::TcpStream,
    ) -> Option<(String, String, std::collections::HashMap<String, String>, String)> {
        use tokio::io::AsyncReadExt;
        let mut raw = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end;
        loop {
            let n = sock.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            raw.extend_from_slice(&tmp[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = pos + 4;
                break;
            }
        }
        let header_str = String::from_utf8_lossy(&raw[..header_end]).to_string();
        let mut lines = header_str.lines();
        let first = lines.next().unwrap_or("");
        let mut parts = first.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("").to_string();
        let mut headers = std::collections::HashMap::new();
        let mut content_len = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vv = v.trim().to_string();
                if kl == "content-length" {
                    content_len = vv.parse().unwrap_or(0);
                }
                headers.insert(kl, vv);
            }
        }
        while raw.len() < header_end + content_len {
            let n = sock.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        let body = String::from_utf8_lossy(&raw[header_end..raw.len().min(header_end + content_len)])
            .to_string();
        Some((method, target, headers, body))
    }

    fn parse_kv_pairs(s: &str) -> std::collections::HashMap<String, String> {
        let mut map = std::collections::HashMap::new();
        for pair in s.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let dec = urlencoding::decode(v)
                    .map(|c| c.into_owned())
                    .unwrap_or_else(|_| v.to_string());
                map.insert(k.to_string(), dec);
            }
        }
        map
    }

    fn all_endpoints_to(base: &str) -> zalo_protocol::endpoints::ServiceEndpoints {
        let mut ep = zalo_protocol::endpoints::ServiceEndpoints::for_domain("zalo.me");
        ep.auth = base.to_string();
        ep.chat = base.to_string();
        ep.chat_e2e = base.to_string();
        ep.group = base.to_string();
        ep.group_e2e = base.to_string();
        ep.group_poll = base.to_string();
        ep.friend = base.to_string();
        ep.profile = base.to_string();
        ep.sticker = base.to_string();
        ep.file = base.to_string();
        ep.up_file = base.to_string();
        ep.zcloud_up_file = base.to_string();
        ep.media_store = base.to_string();
        ep.voice_call = base.to_string();
        ep.conversation = base.to_string();
        ep.group_board = base.to_string();
        ep.board = base.to_string();
        ep.friend_board = base.to_string();
        ep.label = base.to_string();
        ep.alias = base.to_string();
        ep.lan_friend = base.to_string();
        ep.cloud = base.to_string();
        ep.zcloud = base.to_string();
        ep.zfamily = base.to_string();
        ep.reaction = base.to_string();
        ep.ai_features = base.to_string();
        ep.quick_message = base.to_string();
        ep.auto_reply = base.to_string();
        ep.recent_search = base.to_string();
        ep.catalog = base.to_string();
        ep.sync_action = base.to_string();
        ep.banner = base.to_string();
        ep.aext = base.to_string();
        ep.send_to_me_media = base.to_string();
        ep
    }

    #[tokio::test]
    async fn test_mock_http_zalo_26_11_12_encrypted_wire_parity() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        use serde_json::{json, Value};
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::constants::{cli_msg_type, client_type, msg_type};
        use zalo_protocol::crypto::ZpwSekCipher;
        use zalo_protocol::models::{Language, QuoteRef};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_http = format!("http://{addr}");
        let enk_b64 = B64.encode([0x33u8; 32]);
        let enk_srv = enk_b64.clone();

        #[derive(Debug, Clone)]
        struct RecordedReq {
            method: String,
            path: String,
            query: std::collections::HashMap<String, String>,
            decrypted_params: Option<Value>,
        }
        let recorded: Arc<Mutex<Vec<RecordedReq>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_srv = recorded.clone();

        let server = tokio::spawn(async move {
            let cipher = ZpwSekCipher::from_base64(&enk_srv).unwrap();
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let Some((method, target, _headers, body)) = read_full_http_request(&mut sock).await else {
                    continue;
                };
                let (path, qstr) = target.split_once('?').unwrap_or((target.as_str(), ""));
                let q = parse_kv_pairs(qstr);
                let form = parse_kv_pairs(&body);

                let enc_param = form.get("params").or_else(|| q.get("params"));
                let decrypted = enc_param.and_then(|ep| {
                    cipher
                        .decode_aes(ep)
                        .ok()
                        .and_then(|pt| serde_json::from_str::<Value>(&pt).ok())
                });

                rec_srv.lock().unwrap().push(RecordedReq {
                    method: method.clone(),
                    path: path.to_string(),
                    query: q.clone(),
                    decrypted_params: decrypted.clone(),
                });

                if path == "/cdn/avatar.png" {
                    let png_bytes = b"\x89PNG\r\n\x1a\nMOCK";
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        png_bytes.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(png_bytes).await;
                    continue;
                }

                let mut extra_hdr = String::new();
                let resp_body = if path == "/api/social/profile/ping" {
                    let inner_err = json!({
                        "error_code": 600,
                        "error_message": "Kickout session"
                    });
                    let ct = cipher.encode_aes(&inner_err.to_string()).unwrap();
                    json!({ "error_code": 0, "data": ct }).to_string()
                } else if path == "/api/group/getlg/v4" {
                    extra_hdr = "Set-Cookie: zpw_grp_ck=grp_cookie_777; Path=/\r\n".to_string();
                    let inner = json!({ "error_code": 0, "data": { "gridVerMap": {} } });
                    let ct = cipher.encode_aes(&inner.to_string()).unwrap();
                    json!({ "error_code": 0, "data": ct }).to_string()
                } else if path == "/api/login/logOut" {
                    extra_hdr = "Set-Cookie: zpw_logout_seen=1; Path=/\r\n".to_string();
                    json!({ "error_code": 0, "error_message": "Logged out" }).to_string()
                } else {
                    let inner = json!({ "error_code": 0, "data": { "ok": true, "path": path } });
                    let ct = cipher.encode_aes(&inner.to_string()).unwrap();
                    json!({ "error_code": 0, "data": ct }).to_string()
                };

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = ZaloApiClient::new("zalo.me", "imei-wire-test".into(), "LinuxPC".into()).unwrap();
        client
            .set_session_credentials(
                "99887766".into(),
                "sek_live_token".into(),
                enk_b64,
                Some(all_endpoints_to(&base_http)),
                None,
            )
            .unwrap();

        client
            .send_reaction("222222", false, "555001", "1733600001", "/-heart")
            .await
            .unwrap();
        client
            .send_reaction("g888001", true, "555002", "1733600002", "/-strong")
            .await
            .unwrap();

        client
            .create_todo(
                "Hoàn thành parity",
                "Chi tiết công việc",
                &["222222".into(), "333333".into()],
                Some(1735000000000),
            )
            .await
            .unwrap();

        client
            .create_poll("g888001", "Ăn gì trưa nay?", &["Phở".into(), "Bún bò".into()], true, true)
            .await
            .unwrap();

        let photo_quote = QuoteRef {
            msg_id: "9001".into(),
            cli_msg_id: "90010".into(),
            from_uid: "222222".into(),
            sender_name: "An".into(),
            preview: "Ảnh đẹp".into(),
            msg_type: msg_type::PHOTO,
            ts_ms: 1733600000000,
        };
        client
            .send_quote("222222", false, "Đẹp quá!", &photo_quote, 1001)
            .await
            .unwrap();
        client
            .send_quote("g888001", true, "Đồng ý!", &photo_quote, 1002)
            .await
            .unwrap();

        client.send_text("222222", false, "Xin chào", 1003).await.unwrap();
        client.send_sticker("222222", false, 42, 7, 3, 1004).await.unwrap();

        client
            .send_e2ee_message_1_1(
                "222222",
                &[json!({ "toId": "222222", "message": "BASE64_DR_CT", "platform": 1 })],
                2001,
            )
            .await
            .unwrap();
        client
            .send_e2ee_message_group("g888001", "BA_0x04_SENDER_KEY_CT", 2002)
            .await
            .unwrap();
        client
            .send_e2ee_receipt(false, E2eeReceiptKind::Delivered, json!({ "msgInfos": "[]" }))
            .await
            .unwrap();
        client
            .send_e2ee_receipt(true, E2eeReceiptKind::Seen, json!({ "msgInfos": "[]" }))
            .await
            .unwrap();

        let kick_resp = client.ping_active(1).await.unwrap();
        assert_eq!(kick_resp["error_code"].as_i64(), Some(600));
        assert!(ZaloApiClient::is_kickout_response(&kick_resp));
        assert!(kick_resp.get("data").is_none());

        client.get_me().await.unwrap();
        client.get_group_list_v4().await.unwrap();
        assert!(
            client.cookie_header_for_ws().contains("zpw_grp_ck=grp_cookie_777"),
            "get_group_list_v4 must record Set-Cookie headers"
        );

        client.keep_alive().await.unwrap();
        client.renew_session("rnw_tok_1").await.unwrap();
        client.send_delivered_v2(false, json!([])).await.unwrap();
        client.send_seen_v2(true, json!([])).await.unwrap();
        client.get_group_history("g888001", 30).await.unwrap();
        client.get_cloud_recent("g888001", "0", 50).await.unwrap();
        client.get_profiles_v2(&["222222".into()], 0, Language::Vietnamese).await.unwrap();
        client.create_group_v2("Nhóm Rust", &["222222".into()], 3001, Language::Vietnamese).await.unwrap();
        client.update_pinned_convs(&["222222".into()], 1, 0).await.unwrap();
        client.vote_poll(77, &[1, 2]).await.unwrap();
        client.list_quick_messages(0, Language::Vietnamese).await.unwrap();
        client.ai_translate_manual("Hello", "vi", None).await.unwrap();

        let dl = client.download_bytes(&format!("{base_http}/cdn/avatar.png")).await.unwrap();
        assert_eq!(&dl[..4], b"\x89PNG");

        client.logout().await.unwrap();
        assert!(client.cookie_header_for_ws().is_empty(), "logout must clear cookies");
        assert!(client.uid().is_none(), "logout must clear uid");
        assert!(client.send_text("222222", false, "should fail", 9999).await.is_err());

        server.abort();

        let reqs = recorded.lock().unwrap().clone();
        let find = |path: &str| {
            reqs.iter()
                .find(|r| r.path == path)
                .unwrap_or_else(|| panic!("missing request to {path}"))
        };

        let rx1 = find("/api/message/reaction");
        let p = rx1.decrypted_params.as_ref().unwrap();
        assert_eq!(p["toid"], "222222");
        let rl = p["react_list"].as_array().unwrap();
        assert_eq!(rl.len(), 1);
        assert!(rl[0]["clientId"].as_i64().is_some());
        let inner_msg: Value = serde_json::from_str(rl[0]["message"].as_str().unwrap()).unwrap();
        assert_eq!(inner_msg["rMsg"][0]["gMsgID"], "555001");
        assert_eq!(inner_msg["rMsg"][0]["cMsgID"].as_i64(), Some(1733600001));
        assert_eq!(inner_msg["rIcon"], "/-heart");
        assert_eq!(inner_msg["rType"], 5);
        assert_eq!(inner_msg["source"], 6);

        let rxg = find("/api/group/reaction");
        assert_eq!(rxg.decrypted_params.as_ref().unwrap()["grid"], "888001");

        let todo = find("/api/board/personal/todo/create").decrypted_params.as_ref().unwrap();
        assert_eq!(todo["content"], "Hoàn thành parity");
        assert_eq!(todo["description"], "Chi tiết công việc");
        assert_eq!(todo["assignees"].as_str().unwrap(), r#"["222222","333333"]"#);
        assert_eq!(todo["dueDate"].as_i64(), Some(1735000000000));
        assert_eq!(todo["extra"], "{}");
        assert_eq!(todo["dateDefaultType"], 0);
        assert_eq!(todo["status"], 0);
        assert_eq!(todo["watchers"], "[]");
        assert_eq!(todo["schedule"], "");
        assert_eq!(todo["src"], -1);
        assert_eq!(todo["imei"], "imei-wire-test");

        let poll = find("/api/poll/create").decrypted_params.as_ref().unwrap();
        assert_eq!(poll["group_id"], "888001");
        assert_eq!(poll["question"], "Ăn gì trưa nay?");
        assert_eq!(poll["allow_multi_choices"], true);
        assert_eq!(poll["allow_add_new_option"], true);
        assert_eq!(poll["is_anonymous"], true);
        assert_eq!(poll["is_hide_vote_preview"], true);
        assert_eq!(poll["poll_type"], 0);
        assert_eq!(poll["expired_time"], 0);
        assert_eq!(poll["pinAct"], false);
        assert_eq!(poll["src"], 0);

        let q1 = find("/api/message/quote").decrypted_params.as_ref().unwrap();
        assert_eq!(q1["toid"], "222222");
        assert_eq!(q1["qmsgType"].as_i64(), Some(cli_msg_type::PHOTO as i64));
        assert_eq!(q1["qmsgTTL"], 0);
        assert_eq!(q1["qmsgAttach"], "{}");
        assert_eq!(q1["ttl"], 0);

        let qg = find("/api/group/quote").decrypted_params.as_ref().unwrap();
        assert_eq!(qg["grid"], "888001");
        assert_eq!(qg["qmsgType"].as_i64(), Some(cli_msg_type::PHOTO as i64));
        assert_eq!(qg["visibility"], 0);
        assert_eq!(qg["language"], "vi");

        let sms = find("/api/message/sms").decrypted_params.as_ref().unwrap();
        assert_eq!(sms["ttl"], 0);
        let stk = find("/api/message/sticker").decrypted_params.as_ref().unwrap();
        assert_eq!(stk["ttl"], 0);
        assert_eq!(stk["stickerId"], 42);

        let e1 = find("/api/e2ee/pc/message/sms").decrypted_params.as_ref().unwrap();
        assert_eq!(e1["toId"], "222222");
        assert_eq!(e1["message"], "BASE64_DR_CT");
        assert_eq!(e1["platform"], 1);
        assert_eq!(e1["clientId"], 2001);
        assert_eq!(e1["imei"], "imei-wire-test");
        assert_eq!(e1["ttl"], 0);
        assert!(e1.get("e2eeExt").is_some(), "E2EE 1:1 must include e2eeExt");
        assert!(e1.get("listParams").is_none(), "E2EE 1:1 must not use legacy listParams");

        let eg = find("/api/e2ee/pc/group/sms").decrypted_params.as_ref().unwrap();
        assert_eq!(eg["grid"], "888001");
        assert_eq!(eg["clientId"], 2002);
        assert_eq!(eg["message"], "BA_0x04_SENDER_KEY_CT");
        assert_eq!(eg["visibility"], 0);

        let me_req = find("/api/social/profile/me");
        assert_eq!(
            me_req.query.get("os").map(|s| s.as_str()),
            Some("8"),
            "get_me must send os=8 (OS_CODE_LINUX)"
        );

        let lo = find("/api/login/logOut");
        assert_eq!(lo.method, "GET");
        assert!(lo.query.get("time").and_then(|s| s.parse::<i64>().ok()).is_some());
        assert_eq!(
            lo.query.get("client_version").map(|s| s.as_str()),
            Some(client_type::CLIENT_VERSION.to_string().as_str())
        );
        assert_eq!(
            lo.query.get("type").map(|s| s.as_str()),
            Some(client_type::API_TYPE_DESKTOP.to_string().as_str())
        );
        assert_eq!(lo.query.get("imei").map(|s| s.as_str()), Some("imei-wire-test"));
        assert_eq!(lo.query.get("computer_name").map(|s| s.as_str()), Some("LinuxPC"));
    }

    #[tokio::test]
    async fn test_mock_http_19000_unencrypted_fallback_and_send2me_id() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        use serde_json::json;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::models::Language;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_http = format!("http://{addr}");
        let enk_b64 = B64.encode([0x44u8; 32]);
        let enk_srv = enk_b64.clone();

        let server = tokio::spawn(async move {
            let mut reqqr_hits = 0u32;
            for _ in 0..3 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let Some((_method, target, _hdrs, _body)) = read_full_http_request(&mut sock).await else {
                    continue;
                };
                let (path, qstr) = target.split_once('?').unwrap_or((target.as_str(), ""));
                let q = parse_kv_pairs(qstr);

                let resp_body = match path {
                    "/api/login/reqqr" => {
                        reqqr_hits += 1;
                        if reqqr_hits == 1 {
                            assert!(q.contains_key("zcid"), "1st attempt must use ParamsEncryptor");
                            json!({ "error_code": 19000, "error_message": "Disable encrypt" }).to_string()
                        } else {
                            assert!(!q.contains_key("zcid"), "2nd attempt must be unencrypted");
                            assert_eq!(q.get("imei").map(|s| s.as_str()), Some("imei-19000"));
                            assert!(q.contains_key("signkey"));
                            json!({
                                "error_code": 0,
                                "data": {
                                    "token_id": "qr_plain_ok",
                                    "base64_qr": "AA==",
                                    "chk_wait_scan": "http://localhost/s",
                                    "chk_wait_cfirm": "http://localhost/c",
                                    "qr_timeout": 120,
                                    "qr_retry": 2
                                }
                            })
                            .to_string()
                        }
                    }
                    "/api/login/getLoginInfo" => {
                        assert!(!q.contains_key("zcid"));
                        json!({
                            "error_code": 0,
                            "data": {
                                "uid": 776655,
                                "send2me_id": "s2m_776655",
                                "zpw_enk": enk_srv,
                                "zpw_sek": "sek_plain_ok",
                                "zpw_ws": []
                            }
                        })
                        .to_string()
                    }
                    _ => json!({ "error_code": 404 }).to_string(),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = ZaloApiClient::new("zalo.me", "imei-19000".into(), "Linux".into()).unwrap();
        client.override_endpoints(all_endpoints_to(&base_http));
        assert!(client.encrypt_param_enabled());

        let qr = client.request_qr(Language::Vietnamese).await.unwrap();
        assert_eq!(qr.token_id, "qr_plain_ok");
        assert!(!client.encrypt_param_enabled(), "19000 must disable encrypt_param_enabled");

        let sess = client.get_login_info(Language::Vietnamese, None).await.unwrap();
        assert_eq!(sess.uid, "776655");
        assert_eq!(client.send2me_id().as_deref(), Some("s2m_776655"));
        assert_eq!(client.session_meta().send2me_id.as_deref(), Some("s2m_776655"));

        let _ = tokio::time::timeout(Duration::from_secs(1), server).await;
    }

    #[tokio::test]
    async fn test_mock_ws_zalo_26_11_12_full_realtime_parity() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        use futures_util::{SinkExt, StreamExt};
        use serde_json::json;
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_async;
        use tokio_tungstenite::tungstenite::Message as WsMsg;
        use zalo_protocol::constants::{encrypt_type, msg_type};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ws_url = format!("ws://{addr}/ws");
        let cipher_key_b64 = B64.encode([0x6Bu8; 32]);

        let client_frames: Arc<Mutex<Vec<WireFrame>>> = Arc::new(Mutex::new(Vec::new()));
        let cf_srv = client_frames.clone();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();

            let send_double = |cmd: i32, sub_cmd: i32, inner_data: serde_json::Value, announce: Option<&str>| {
                let double_env = json!({
                    "error_code": 0,
                    "error_message": "Successful.",
                    "data": inner_data,
                });
                WireFrame::encode_server_frame(
                    cmd,
                    sub_cmd,
                    &double_env,
                    encrypt_type::AES_GCM_ZLIB,
                    Some(&cipher_key_b64),
                    announce,
                )
                .unwrap()
            };

            ws.send(WsMsg::Binary(
                send_double(
                    signal_cmd::AUTHEN,
                    1,
                    json!({
                        "uid": 99887766,
                        "qCmds": [{ "cmd": 510, "subCmd": 1 }],
                        "ctrl_qCmds": [{ "cmd": 603, "subCmd": 1 }]
                    }),
                    Some(&cipher_key_b64),
                )
                .into(),
            ))
            .await
            .unwrap();

            ws.send(WsMsg::Binary(
                send_double(
                    signal_cmd::PUSH_MSG_1_1,
                    1,
                    json!({
                        "msgs": [
                            {
                                "msgId": 90001001i64,
                                "cliMsgId": 1733600001i64,
                                "uidFrom": 222222i64,
                                "idTo": 99887766i64,
                                "dName": "Trần Bình",
                                "msgType": "webchat",
                                "content": "Chào bạn từ peer!",
                                "ts": 1733600001000i64
                            },
                            {
                                "msgId": 90001002i64,
                                "cliMsgId": 1733600002i64,
                                "uidFrom": "222222",
                                "idTo": "99887766",
                                "dName": "Trần Bình",
                                "msgType": "chat.photo",
                                "content": {
                                    "title": "sunset.jpg",
                                    "href": "https://cdn.zalo.me/sunset.jpg",
                                    "thumb": "https://cdn.zalo.me/sunset_t.jpg",
                                    "params": "{\"width\":1920,\"height\":1080}"
                                },
                                "ts": 1733600002000i64
                            },
                            {
                                "msgId": 90001003i64,
                                "cliMsgId": 1733600003i64,
                                "uidFrom": "0",
                                "idTo": "222222",
                                "dName": "Me",
                                "msgType": "webchat",
                                "content": "Đồng bộ từ điện thoại",
                                "ts": 1733600003000i64
                            },
                            {
                                "msgId": 90001004i64,
                                "cliMsgId": 1733600004i64,
                                "uidFrom": "0",
                                "idTo": "0",
                                "dName": "Cloud của tôi",
                                "msgType": "webchat",
                                "content": "Ghi chú Cloud",
                                "ts": 1733600004000i64
                            },
                            {
                                "msgId": 90001005i64,
                                "cliMsgId": 1733600005i64,
                                "uidFrom": "222222",
                                "idTo": "99887766",
                                "msgType": "chat.undo",
                                "content": "{\"globalMsgId\":90001001,\"cliMsgId\":1733600001}",
                                "ts": 1733600005000i64
                            }
                        ]
                    }),
                    None,
                )
                .into(),
            ))
            .await
            .unwrap();

            ws.send(WsMsg::Binary(
                send_double(
                    signal_cmd::PUSH_STATUS_1_1,
                    1,
                    json!({
                        "delivereds": [{ "msgId": 90001003i64, "threadId": "222222", "seen": 0, "deliveredUids": ["222222"] }],
                        "seens": [{ "msgId": "90001003", "idTo": "222222" }]
                    }),
                    None,
                )
                .into(),
            ))
            .await
            .unwrap();
            ws.send(WsMsg::Binary(
                send_double(
                    signal_cmd::PUSH_STATUS_GROUP,
                    1,
                    json!({
                        "groupSeens": [{ "groupId": 888001i64, "msgId": 777001i64, "seenUids": ["222222"] }]
                    }),
                    None,
                )
                .into(),
            ))
            .await
            .unwrap();

            ws.send(WsMsg::Binary(
                send_double(
                    signal_cmd::CTRL_ACTION,
                    1,
                    json!({
                        "actions": [
                            { "act_type": "typing", "act": "typing", "data": "\"uid\":\"222222\",\"ts\":\"1733600000000\"" },
                            { "act_type": "typing", "act": "gtyping", "data": "\"uid\":\"333333\",\"gid\":\"888001\",\"ts\":\"1733600000000\"" },
                            { "act_type": "profile", "act": "online_status", "data": "{\"uid\":\"222222\",\"lastOnline\":1733600099000}" }
                        ]
                    }),
                    None,
                )
                .into(),
            ))
            .await
            .unwrap();

            ws.send(WsMsg::Binary(
                send_double(
                    signal_cmd::CTRL_PUSH_REACT,
                    1,
                    json!({
                        "reacts": [{
                            "uidFrom": "222222",
                            "idTo": "99887766",
                            "content": "{\"rMsg\":[{\"gMsgID\":\"90001003\",\"cMsgID\":1733600003}],\"rIcon\":\"/-heart\",\"rType\":5}"
                        }],
                        "reactGroups": [{
                            "uidFrom": "333333",
                            "idTo": "888001",
                            "content": "{\"rMsg\":[{\"gMsgID\":\"777001\",\"cMsgID\":1}],\"rIcon\":\"\",\"rType\":-1}"
                        }]
                    }),
                    None,
                )
                .into(),
            ))
            .await
            .unwrap();

            ws.send(WsMsg::Binary(
                send_double(
                    signal_cmd::CTRL_PUSH_CTRL,
                    1,
                    json!({
                        "controls": [
                            {
                                "controlId": 10001,
                                "content": "{\"act_type\":\"voip\",\"act\":\"ring\",\"data\":{\"callId\":\"call_77\",\"fromUid\":\"222222\"}}"
                            },
                            {
                                "controlId": 10002,
                                "content": { "act_type": "group", "act": "join", "data": { "groupId": "888001" } }
                            },
                            {
                                "controlId": 10003,
                                "content": { "act_type": "fr", "act": "accept", "data": { "uid": "444444" } }
                            }
                        ]
                    }),
                    None,
                )
                .into(),
            ))
            .await
            .unwrap();

            let ids_25: Vec<serde_json::Value> = (1..=25)
                .map(|i| json!({ "msgId": 50000 + i, "actionId": 60000 + i }))
                .collect();
            ws.send(WsMsg::Binary(
                send_double(
                    signal_cmd::HAS_MSG,
                    1,
                    json!({
                        "queueId": { "cmd": 510, "subCmd": 1, "queueName": "q_1_1" },
                        "ids": ids_25
                    }),
                    None,
                )
                .into(),
            ))
            .await
            .unwrap();

            ws.send(WsMsg::Binary(
                send_double(signal_cmd::E2EE_RECEIVE_ONEONE, 1, json!({ "msgs": [{ "msgId": "e1" }] }), None).into(),
            ))
            .await
            .unwrap();
            ws.send(WsMsg::Binary(
                send_double(signal_cmd::E2EE_RECEIVE_GROUP, 1, json!({ "groupMsgs": [{ "msgId": "eg1" }] }), None).into(),
            ))
            .await
            .unwrap();
            ws.send(WsMsg::Binary(
                send_double(signal_cmd::CLOUD_PUSH, 1, json!({ "cloudEvent": "sync" }), None).into(),
            ))
            .await
            .unwrap();
            ws.send(WsMsg::Binary(
                send_double(signal_cmd::CLEAR_UNREADS_1_1, 1, json!({ "clearUnreads": [{ "uid": "222222" }] }), None).into(),
            ))
            .await
            .unwrap();

            let mut pull_510_count = 0u32;
            while let Some(Ok(msg)) = ws.next().await {
                if let WsMsg::Binary(bytes) = msg {
                    if let Ok(f) = WireFrame::decode_raw(&bytes) {
                        cf_srv.lock().unwrap().push(f.clone());
                        if f.cmd as i32 == signal_cmd::PULL_MSG_1_1 {
                            pull_510_count += 1;
                            if pull_510_count == 1 {
                                ws.send(WsMsg::Binary(
                                    send_double(
                                        signal_cmd::PULL_MSG_1_1,
                                        1,
                                        json!({
                                            "more": true,
                                            "lastActionId": "5001",
                                            "msgs": [{
                                                "msgId": "off_msg_1",
                                                "uidFrom": "222222",
                                                "idTo": "99887766",
                                                "msgType": "webchat",
                                                "content": "Tin nhắn offline trang 1"
                                            }]
                                        }),
                                        None,
                                    )
                                    .into(),
                                ))
                                .await
                                .unwrap();
                            } else {
                                ws.send(WsMsg::Binary(
                                    send_double(
                                        signal_cmd::PULL_MSG_1_1,
                                        1,
                                        json!({
                                            "more": false,
                                            "lastActionId": "5002",
                                            "msgs": [{
                                                "msgId": "off_msg_2",
                                                "uidFrom": "222222",
                                                "idTo": "99887766",
                                                "msgType": "webchat",
                                                "content": "Tin nhắn offline trang 2"
                                            }]
                                        }),
                                        None,
                                    )
                                    .into(),
                                ))
                                .await
                                .unwrap();
                            }
                        }
                    }
                }
            }
        });

        let (handle, mut rx) = socket::spawn_socket_engine(
            socket::SocketConfig {
                ws_urls: vec![ws_url],
                cookie_header: "zpw_sek=live".into(),
                domain: "zalo.me".into(),
                ping_interval_secs: 60,
                max_retries: Some(0),
            }
            .with_uid("99887766")
            .with_send2me_id("cloud_of_me"),
        );

        let mut events = Vec::new();
        let deadline = tokio::time::sleep(Duration::from_secs(3));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = &mut deadline => break,
                Some(ev) = rx.recv() => {
                    events.push(ev);
                    let has_off_p2 = events.iter().any(|e| matches!(e, RealtimeEvent::IncomingMessage(m) if m.msg_id == "off_msg_2"));
                    let has_clear = events.iter().any(|e| matches!(e, RealtimeEvent::ClearUnreads { .. }));
                    if has_off_p2 && has_clear && events.len() >= 20 {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        break;
                    }
                }
            }
        }
        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(1), server).await;

        assert!(events.iter().any(|e| matches!(
            e,
            RealtimeEvent::AuthenticatedQueues { q_cmds, ctrl_q_cmds }
                if q_cmds.len() == 1 && ctrl_q_cmds.len() == 1
        )));

        let peer_msg = events
            .iter()
            .find_map(|e| match e {
                RealtimeEvent::IncomingMessage(m) if m.msg_id == "90001001" => Some(m),
                _ => None,
            })
            .expect("missing peer webchat message");
        assert_eq!(peer_msg.conv_id, "222222");
        assert!(!peer_msg.is_outgoing);
        assert_eq!(peer_msg.msg_type, msg_type::TEXT);
        assert_eq!(peer_msg.cli_msg_id, "1733600001");

        let photo_msg = events
            .iter()
            .find_map(|e| match e {
                RealtimeEvent::IncomingMessage(m) if m.msg_id == "90001002" => Some(m),
                _ => None,
            })
            .expect("missing chat.photo message");
        assert_eq!(photo_msg.msg_type, msg_type::PHOTO);
        let att = photo_msg.attachment.as_ref().expect("expected Attachment");
        assert_eq!(att.url.as_deref(), Some("https://cdn.zalo.me/sunset.jpg"));
        assert_eq!(att.width, Some(1920));
        assert_eq!(att.height, Some(1080));

        let sync_out = events
            .iter()
            .find_map(|e| match e {
                RealtimeEvent::IncomingMessage(m) if m.msg_id == "90001003" => Some(m),
                _ => None,
            })
            .expect("missing multi-device outgoing sync message");
        assert_eq!(sync_out.conv_id, "222222");
        assert!(sync_out.is_outgoing);

        let cloud_self = events
            .iter()
            .find_map(|e| match e {
                RealtimeEvent::IncomingMessage(m) if m.msg_id == "90001004" => Some(m),
                _ => None,
            })
            .expect("missing Cloud self-message");
        assert_eq!(cloud_self.conv_id, "cloud_of_me");
        assert!(cloud_self.is_outgoing);

        assert!(events.iter().any(|e| matches!(
            e,
            RealtimeEvent::MessageRecalled { conv_id, msg_id }
                if conv_id == "222222" && msg_id == "90001001"
        )));

        assert!(events.iter().any(|e| matches!(
            e,
            RealtimeEvent::MessageStatusUpdate { conv_id, msg_id, status }
                if conv_id == "222222" && msg_id == "90001003" && *status == msg_type::STATUS_DELIVERED
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            RealtimeEvent::MessageStatusUpdate { conv_id, msg_id, status }
                if conv_id == "222222" && msg_id == "90001003" && *status == msg_type::STATUS_SEEN
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            RealtimeEvent::MessageStatusUpdate { conv_id, msg_id, status }
                if conv_id == "g888001" && msg_id == "777001" && *status == msg_type::STATUS_SEEN
        )));

        assert!(events.iter().any(|e| matches!(
            e,
            RealtimeEvent::TypingIndicator { conv_id, user_id, is_typing: true }
                if conv_id == "222222" && user_id == "222222"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            RealtimeEvent::TypingIndicator { conv_id, user_id, is_typing: true }
                if conv_id == "g888001" && user_id == "333333"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            RealtimeEvent::FriendPresence { user_id, is_online: true, last_seen_ms: 1733600099000 }
                if user_id == "222222"
        )));

        assert!(events.iter().any(|e| matches!(
            e,
            RealtimeEvent::ReactionUpdate { conv_id, reaction }
                if conv_id == "222222" && reaction.msg_id == "90001003" && reaction.icon == "/-heart"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            RealtimeEvent::ReactionRemoved { conv_id, msg_id, user_id, .. }
                if conv_id == "g888001" && msg_id == "777001" && user_id == "333333"
        )));

        assert!(events.iter().any(|e| matches!(
            e,
            RealtimeEvent::CallSignal { call_id, from_uid, action, .. }
                if call_id == "call_77" && from_uid == "222222" && action == "ring"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            RealtimeEvent::ControlEvent { control_id, act_type, act, .. }
                if control_id == "10002" && act_type == "group" && act == "join"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            RealtimeEvent::ControlEvent { control_id, act_type, act, .. }
                if control_id == "10003" && act_type == "fr" && act == "accept"
        )));

        assert!(events.iter().any(|e| matches!(
            e,
            RealtimeEvent::HasMessages { queue_id, ids } if queue_id == "q_1_1" && ids.len() == 25
        )));
        assert!(events.iter().any(|e| matches!(e, RealtimeEvent::E2eeFrame { cmd: 551, .. })));
        assert!(events.iter().any(|e| matches!(e, RealtimeEvent::E2eeFrame { cmd: 552, .. })));
        assert!(events.iter().any(|e| matches!(e, RealtimeEvent::CloudPush { .. })));
        assert!(events.iter().any(|e| matches!(
            e,
            RealtimeEvent::ClearUnreads { conv_id, is_group: false } if conv_id == "222222"
        )));
        assert!(events.iter().any(|e| matches!(e, RealtimeEvent::IncomingMessage(m) if m.msg_id == "off_msg_2")));

        let sent = client_frames.lock().unwrap().clone();
        let pulls_510: Vec<&WireFrame> = sent
            .iter()
            .filter(|f| f.cmd as i32 == signal_cmd::PULL_MSG_1_1)
            .collect();
        assert_eq!(pulls_510.len(), 2, "expected 2 paginated PULL_MSG_1_1 frames");
        assert_eq!(pulls_510[0].data["first"], true);
        assert_eq!(pulls_510[0].data["lastId"], "1");
        assert_eq!(pulls_510[1].data["first"], false);
        assert_eq!(pulls_510[1].data["lastId"], "5001");

        assert!(
            sent.iter().any(|f| f.cmd as i32 == signal_cmd::CTRL_PULL_CTRL && f.data["first"] == true),
            "expected automatic CTRL_PULL_CTRL (603) pull frame"
        );

        let get_msgs: Vec<&WireFrame> = sent
            .iter()
            .filter(|f| f.cmd as i32 == signal_cmd::GET_MSG)
            .collect();
        assert_eq!(get_msgs.len(), 2, "25 HAS_MSG IDs must split into 2 GET_MSG chunks (20 + 5)");
        assert_eq!(get_msgs[0].sub_cmd, 0);
        assert_eq!(get_msgs[0].data["ids"].as_array().unwrap().len(), 20);
        assert_eq!(get_msgs[1].data["ids"].as_array().unwrap().len(), 5);
    }

    #[tokio::test]
    async fn test_mock_ws_auth_expired_on_kickout_600_and_close_3000_stops_reconnect() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        use futures_util::SinkExt;
        use serde_json::json;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_async;
        use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
        use tokio_tungstenite::tungstenite::protocol::CloseFrame;
        use tokio_tungstenite::tungstenite::Message as WsMsg;
        use zalo_protocol::constants::encrypt_type;

        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let ws_url = format!("ws://{addr}/ws");
            let key = B64.encode([0x71u8; 32]);
            let accepts = Arc::new(AtomicUsize::new(0));
            let acc_srv = accepts.clone();

            let srv = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    acc_srv.fetch_add(1, Ordering::SeqCst);
                    let mut ws = accept_async(stream).await.unwrap();
                    let kick = WireFrame::encode_server_frame(
                        signal_cmd::AUTHEN,
                        1,
                        &json!({ "error_code": 600, "error_message": "Kickout" }),
                        encrypt_type::AES_GCM_ZLIB,
                        Some(&key),
                        Some(&key),
                    )
                    .unwrap();
                    let _ = ws.send(WsMsg::Binary(kick.into())).await;
                }
            });

            let (handle, mut rx) = socket::spawn_socket_engine(socket::SocketConfig {
                ws_urls: vec![ws_url],
                cookie_header: "zpw_sek=expired".into(),
                domain: "zalo.me".into(),
                ping_interval_secs: 60,
                max_retries: Some(5),
            });

            let mut saw_expired = false;
            let deadline = tokio::time::sleep(Duration::from_secs(2));
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    ev = rx.recv() => match ev {
                        Some(RealtimeEvent::AuthExpired) => {
                            saw_expired = true;
                        }
                        None => break,
                        _ => {}
                    }
                }
            }
            handle.shutdown();
            srv.abort();
            assert!(saw_expired, "expected RealtimeEvent::AuthExpired on error_code 600");
            assert_eq!(accepts.load(Ordering::SeqCst), 1, "reconnect loop MUST stop after kickout 600");
        }

        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let ws_url = format!("ws://{addr}/ws");
            let accepts = Arc::new(AtomicUsize::new(0));
            let acc_srv = accepts.clone();

            let srv = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    acc_srv.fetch_add(1, Ordering::SeqCst);
                    let mut ws = accept_async(stream).await.unwrap();
                    let _ = ws
                        .send(WsMsg::Close(Some(CloseFrame {
                            code: CloseCode::Library(3000),
                            reason: "NOT_AUTHENTICATED".into(),
                        })))
                        .await;
                }
            });

            let (handle, mut rx) = socket::spawn_socket_engine(socket::SocketConfig {
                ws_urls: vec![ws_url],
                cookie_header: "zpw_sek=bad".into(),
                domain: "zalo.me".into(),
                ping_interval_secs: 60,
                max_retries: Some(5),
            });

            let mut saw_expired = false;
            let deadline = tokio::time::sleep(Duration::from_secs(2));
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    ev = rx.recv() => match ev {
                        Some(RealtimeEvent::AuthExpired) => {
                            saw_expired = true;
                        }
                        None => break,
                        _ => {}
                    }
                }
            }
            handle.shutdown();
            srv.abort();
            assert!(saw_expired, "expected RealtimeEvent::AuthExpired on WS close 3000");
            assert_eq!(accepts.load(Ordering::SeqCst), 1, "reconnect loop MUST stop after close 3000");
        }
    }

    #[tokio::test]
    async fn test_mock_ws_ping_timeout_triggers_reconnect() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        use futures_util::{SinkExt, StreamExt};
        use serde_json::json;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_async;
        use tokio_tungstenite::tungstenite::Message as WsMsg;
        use zalo_protocol::constants::encrypt_type;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ws_url = format!("ws://{addr}/ws");
        let key = B64.encode([0x55u8; 32]);
        let connects = Arc::new(AtomicUsize::new(0));
        let conn_srv = connects.clone();

        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let n = conn_srv.fetch_add(1, Ordering::SeqCst) + 1;
                let k = key.clone();
                tokio::spawn(async move {
                    let mut ws = accept_async(stream).await.unwrap();
                    let auth = WireFrame::encode_server_frame(
                        signal_cmd::AUTHEN,
                        1,
                        &json!({ "uid": "ping_uid" }),
                        encrypt_type::AES_GCM_ZLIB,
                        Some(&k),
                        Some(&k),
                    )
                    .unwrap();
                    let _ = ws.send(WsMsg::Binary(auth.into())).await;
                    while let Some(Ok(WsMsg::Binary(bytes))) = ws.next().await {
                        if n >= 2 {
                            if let Ok(f) = WireFrame::decode_raw(&bytes) {
                                if f.cmd as i32 == signal_cmd::PING {
                                    let pong = WireFrame::with_sub_cmd(signal_cmd::PING, 1, f.data).encode();
                                    let _ = ws.send(WsMsg::Binary(pong.into())).await;
                                }
                            }
                        }
                    }
                });
            }
        });

        let (handle, mut rx) = socket::spawn_socket_engine(
            socket::SocketConfig {
                ws_urls: vec![ws_url],
                cookie_header: "zpw_sek=test".into(),
                domain: "zalo.me".into(),
                ping_interval_secs: 60,
                max_retries: Some(2),
            }
            .with_ping_timeout_ms(120),
        );

        let mut saw_timeout_disconnect = false;
        let mut saw_second_connect = false;
        let mut auth_count = 0usize;
        let deadline = tokio::time::sleep(Duration::from_secs(4));
        tokio::pin!(deadline);

        loop {
            tokio::select! {
                _ = &mut deadline => break,
                Some(ev) = rx.recv() => match ev {
                    RealtimeEvent::Authenticated { .. } => {
                        auth_count += 1;
                        if auth_count == 1 {
                            handle
                                .send_frame(WireFrame::new(signal_cmd::PING, json!({ "eventId": 7777 })))
                                .unwrap();
                        } else {
                            saw_second_connect = true;
                            break;
                        }
                    }
                    RealtimeEvent::Disconnected { reason } if reason.contains("PING_TIMEOUT") => {
                        saw_timeout_disconnect = true;
                    }
                    _ => {}
                }
            }
        }
        handle.shutdown();
        srv.abort();
        assert!(saw_timeout_disconnect, "expected PING_TIMEOUT disconnect");
        assert!(saw_second_connect, "expected automatic reconnect after PING_TIMEOUT");
        assert!(connects.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn test_mock_ws_rich_content_clear_react_pong_event_id_and_max_conn() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        use futures_util::{SinkExt, StreamExt};
        use serde_json::json;
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_async;
        use tokio_tungstenite::tungstenite::Message as WsMsg;
        use zalo_protocol::constants::{encrypt_type, msg_type};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ws_url = format!("ws://{addr}/ws");
        let key = B64.encode([0x49u8; 32]);

        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            let enc = |cmd: i32, data: serde_json::Value, ann: Option<&str>| {
                WireFrame::encode_server_frame(
                    cmd,
                    1,
                    &json!({ "error_code": 0, "data": data }),
                    encrypt_type::AES_GCM_ZLIB,
                    Some(&key),
                    ann,
                )
                .unwrap()
            };

            ws.send(WsMsg::Binary(enc(signal_cmd::AUTHEN, json!({ "uid": "99887766" }), Some(&key)).into()))
                .await
                .unwrap();

            ws.send(WsMsg::Binary(
                enc(
                    signal_cmd::PUSH_MSG_GROUP,
                    json!({
                        "groupMsgs": [
                            {
                                "msgId": "g_vid_1",
                                "uidFrom": "222222",
                                "idTo": "888001",
                                "msgType": "chat.video.msg",
                                "content": {
                                    "title": "clip.mp4",
                                    "href": "https://cdn.zalo.me/clip.mp4",
                                    "thumb": "https://cdn.zalo.me/clip.jpg",
                                    "params": "{\"duration\":12000,\"fileSize\":524288}"
                                },
                                "quote": {
                                    "globalMsgId": "q_10",
                                    "cliMsgId": "qc_10",
                                    "ownerId": "333333",
                                    "fromD": "Lan",
                                    "msg": "Gửi clip đi",
                                    "cliMsgType": 1,
                                    "ts": 1733600000000i64
                                },
                                "mentions": "[{\"uid\":\"333333\",\"pos\":0,\"len\":4,\"dName\":\"Lan\"}]"
                            },
                            {
                                "msgId": "g_file_1",
                                "uidFrom": "222222",
                                "idTo": "888001",
                                "msgType": "share.file",
                                "content": { "title": "report.pdf", "href": "https://cdn.zalo.me/report.pdf", "params": "{\"fileSize\":1024}" }
                            },
                            {
                                "msgId": "g_voice_1",
                                "uidFrom": "222222",
                                "idTo": "888001",
                                "msgType": "chat.voice",
                                "content": { "href": "https://cdn.zalo.me/v.aac", "params": "{\"duration\":7}" }
                            },
                            {
                                "msgId": "g_stk_1",
                                "uidFrom": "222222",
                                "idTo": "888001",
                                "msgType": "chat.sticker",
                                "content": { "id": 9901, "catId": 12 }
                            },
                            {
                                "msgId": "g_poll_1",
                                "uidFrom": "222222",
                                "idTo": "888001",
                                "msgType": "group.poll",
                                "content": {
                                    "poll_id": 505,
                                    "question": "Họp lúc mấy giờ?",
                                    "options": [
                                        { "option_id": 1, "content": "9h", "voters": ["222222"] },
                                        { "option_id": 2, "content": "10h", "voters": [] }
                                    ],
                                    "allow_multi_choices": true,
                                    "is_anonymous": false
                                }
                            }
                        ]
                    }),
                    None,
                )
                .into(),
            ))
            .await
            .unwrap();

            ws.send(WsMsg::Binary(
                enc(
                    signal_cmd::CTRL_PUSH_CLEAR_REACT,
                    json!({
                        "reacts": [{
                            "uidFrom": "222222",
                            "idTo": "99887766",
                            "content": "{\"rMsg\":[{\"gMsgID\":\"m_clear_1\"}],\"rIcon\":\"/-heart\",\"rType\":5}"
                        }]
                    }),
                    None,
                )
                .into(),
            ))
            .await
            .unwrap();

            while let Some(Ok(WsMsg::Binary(bytes))) = ws.next().await {
                if let Ok(f) = WireFrame::decode_raw(&bytes) {
                    if f.cmd as i32 == signal_cmd::PING {
                        let wrong = WireFrame::with_sub_cmd(signal_cmd::PING, 1, json!({ "eventId": 999999 })).encode();
                        let _ = ws.send(WsMsg::Binary(wrong.into())).await;
                        let exact = WireFrame::with_sub_cmd(signal_cmd::PING, 1, f.data).encode();
                        let _ = ws.send(WsMsg::Binary(exact.into())).await;
                        let max_conn = enc(signal_cmd::MAX_CONNECTION, json!({}), None);
                        let _ = ws.send(WsMsg::Binary(max_conn.into())).await;
                        break;
                    }
                }
            }
        });

        let (handle, mut rx) = socket::spawn_socket_engine(
            socket::SocketConfig {
                ws_urls: vec![ws_url],
                cookie_header: "zpw_sek=t".into(),
                domain: "zalo.me".into(),
                ping_interval_secs: 60,
                max_retries: Some(3),
            }
            .with_uid("99887766"),
        );

        let mut events = Vec::new();
        let deadline = tokio::time::sleep(Duration::from_secs(3));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = &mut deadline => break,
                ev = rx.recv() => match ev {
                    Some(e) => {
                        if matches!(e, RealtimeEvent::Authenticated { .. }) {
                            handle.send_frame(WireFrame::new(signal_cmd::PING, json!({ "eventId": 4242 }))).unwrap();
                        }
                        events.push(e);
                    }
                    None => break,
                }
            }
        }
        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(1), srv).await;

        let find_msg = |id: &str| {
            events
                .iter()
                .find_map(|e| match e {
                    RealtimeEvent::IncomingMessage(m) if m.msg_id == id => Some(m),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing msg {id}"))
        };

        let vid = find_msg("g_vid_1");
        assert_eq!(vid.conv_id, "g888001");
        assert_eq!(vid.msg_type, msg_type::VIDEO);
        assert_eq!(vid.attachment.as_ref().unwrap().duration_secs, Some(12));
        assert_eq!(vid.attachment.as_ref().unwrap().size_bytes, 524288);
        assert_eq!(vid.quote.as_ref().unwrap().msg_id, "q_10");
        assert_eq!(vid.mentions.len(), 1);
        assert_eq!(vid.mentions[0].uid, "333333");

        let file = find_msg("g_file_1");
        assert_eq!(file.msg_type, msg_type::FILE);
        assert_eq!(file.attachment.as_ref().unwrap().name, "report.pdf");

        let voice = find_msg("g_voice_1");
        assert_eq!(voice.msg_type, msg_type::VOICE);
        assert_eq!(voice.attachment.as_ref().unwrap().duration_secs, Some(7));

        let stk = find_msg("g_stk_1");
        assert_eq!(stk.msg_type, msg_type::STICKER);
        assert_eq!(stk.sticker_id.as_deref(), Some("9901"));

        let poll = find_msg("g_poll_1");
        assert_eq!(poll.msg_type, msg_type::POLL);
        assert_eq!(poll.poll.as_ref().unwrap().id, "505");
        assert_eq!(poll.poll.as_ref().unwrap().options.len(), 2);

        assert!(events.iter().any(|e| matches!(
            e,
            RealtimeEvent::ReactionRemoved { conv_id, msg_id, .. }
                if conv_id == "222222" && msg_id == "m_clear_1"
        )));
        let pong_count = events.iter().filter(|e| matches!(e, RealtimeEvent::Pong { .. })).count();
        assert_eq!(pong_count, 1, "stale mismatched PONG eventId must be ignored, exact eventId emits 1 Pong");
        assert!(events.iter().any(|e| matches!(e, RealtimeEvent::AuthExpired)));
    }

    #[tokio::test]
    async fn test_repro_ws_bare_origin_url_sends_root_slash_request_target() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (line_tx, line_rx) = tokio::sync::oneshot::channel::<String>();

        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or_default().to_string();
                let _ = line_tx.send(first_line);
                let _ = sock
                    .write_all(b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });

        let (handle, _rx) = socket::spawn_socket_engine(socket::SocketConfig {
            ws_urls: vec![format!("ws://{addr}")],
            cookie_header: "zpw_sek=test.1.a0.abc".into(),
            domain: "zalo.me".into(),
            ping_interval_secs: 60,
            max_retries: Some(0),
        });

        let request_line = tokio::time::timeout(Duration::from_secs(3), line_rx)
            .await
            .expect("timed out waiting for WS handshake request")
            .unwrap();
        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(1), srv).await;

        assert!(
            request_line.starts_with("GET /?zpw_ver="),
            "bare-origin WS endpoint must normalize to root '/' request-target, got: {request_line:?}"
        );
    }

    #[tokio::test]
    async fn test_repro_ws_shutdown_cancels_inflight_connect_handshake() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<()>();

        let srv = tokio::spawn(async move {
            if let Ok((_held_sock, _)) = listener.accept().await {
                let _ = accepted_tx.send(());
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });

        let (handle, mut rx) = socket::spawn_socket_engine(socket::SocketConfig {
            ws_urls: vec![format!("ws://{addr}/ws")],
            cookie_header: "zpw_sek=test.1.a0.abc".into(),
            domain: "zalo.me".into(),
            ping_interval_secs: 60,
            max_retries: Some(0),
        });

        tokio::time::timeout(Duration::from_secs(2), accepted_rx)
            .await
            .expect("socket never connected to listener")
            .unwrap();
        handle.shutdown();

        let closed = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await;
        srv.abort();
        assert!(
            matches!(closed, Ok(None)),
            "shutdown() must cancel an in-flight WS connect_async immediately, got: {closed:?}"
        );
    }

    #[tokio::test]
    async fn test_repro_set_app_cookie_no_duplicate_zpw_sek_and_clean_clear() {
        use base64::Engine as _;
        use reqwest::cookie::CookieStore;
        use reqwest::header::HeaderValue;
        use reqwest::Url;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let client = ZaloApiClient::new("zalo.me", "imei-ck-test".into(), "Linux".into()).unwrap();
        client.set_app_cookie("sek_single_token");
        let enk = base64::engine::general_purpose::STANDARD.encode([0x42u8; 32]);
        client
            .set_session_credentials(
                "10001".into(),
                "sek_single_token".into(),
                enk,
                None,
                None,
            )
            .unwrap();

        for u in [
            "https://tt-profile-wpa.chat.zalo.me/api/social/profile/me",
            "https://wpa.zalo.me/api/login/getLoginInfo",
            "https://label-wpa.api.zalo.me/api/convlabel/get",
            "https://api.zaloapp.com/test",
        ] {
            let parsed = Url::parse(u).unwrap();
            let hdr = client
                .cookie_jar
                .cookies(&parsed)
                .expect("expected zpw_sek cookie");
            let hdr_str = hdr.to_str().unwrap();
            let count = hdr_str.matches("zpw_sek=").count();
            assert_eq!(
                count, 1,
                "expected exactly 1 zpw_sek cookie for {u}, got {count}: {hdr_str:?}"
            );
        }

        let sub_url = Url::parse("https://tt-profile-wpa.chat.zalo.me/api/social/profile/me").unwrap();
        let sub_ck = HeaderValue::from_static("z_sub_only=stale_val; Path=/");
        client
            .cookie_jar
            .set_cookies(&mut std::iter::once(&sub_ck), &sub_url);
        assert!(
            client
                .cookie_jar
                .cookies(&sub_url)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("z_sub_only=stale_val")
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cdn_srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = b"HTTP/1.1 200 OK\r\nSet-Cookie: cdn_tracker=third_party; Path=/\r\nContent-Length: 4\r\nConnection: close\r\n\r\n\x89PNG";
                let _ = sock.write_all(resp).await;
            }
        });
        let _ = client
            .download_bytes(&format!("http://{addr}/avatar.png"))
            .await
            .unwrap();
        let _ = cdn_srv.await;
        assert!(
            !client.cookie_header_for_ws().contains("cdn_tracker="),
            "download_bytes must not pollute Zalo session cookies: {}",
            client.cookie_header_for_ws()
        );

        client.clear_session();
        assert!(
            client.cookie_jar.cookies(&sub_url).is_none(),
            "clear_session must wipe cookies on arbitrary subdomains too, got: {:?}",
            client.cookie_jar.cookies(&sub_url)
        );
    }

    #[tokio::test]
    async fn test_repro_sync_endpoints_archived_quickmsg_todo_cloud_wire_parity() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        use serde_json::{json, Value};
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::crypto::ZpwSekCipher;
        use zalo_protocol::endpoints::ServiceEndpoints;
        use zalo_protocol::models::Language;

        let enk = B64.encode([0x33u8; 32]);
        let cipher_srv = ZpwSekCipher::from_base64(&enk).unwrap();

        let bad_conv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_conv_base = format!("http://{}", bad_conv_listener.local_addr().unwrap());
        let bad_conv_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = bad_conv_listener.accept().await else { break };
                let _ = read_full_http_request(&mut sock).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found")
                    .await;
            }
        });

        let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_base = format!("http://{}", api_listener.local_addr().unwrap());
        let recorded: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_srv = recorded.clone();
        let api_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = api_listener.accept().await else { break };
                let Some((method, path_q, _hdrs, body)) = read_full_http_request(&mut sock).await else {
                    continue;
                };
                let (path, qs) = path_q.split_once('?').unwrap_or((&path_q, ""));
                let mut params_enc = None;
                for pair in qs.split('&').chain(if method == "POST" { body.split('&') } else { "".split('&') }) {
                    if let Some((k, v)) = pair.split_once('=') {
                        if k == "params" {
                            params_enc = Some(urlencoding::decode(v).unwrap_or_default().into_owned());
                        }
                    }
                }
                let dec = params_enc
                    .and_then(|e| cipher_srv.decode_aes(&e).ok())
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    .unwrap_or(Value::Null);
                rec_srv.lock().unwrap().push((path.to_string(), dec));

                let ok_body = r#"{"error_code":0,"error_message":"Successful.","data":{}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    ok_body.len(),
                    ok_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = ZaloApiClient::new("zalo.me", "imei-sync-test".into(), "Linux".into()).unwrap();
        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        ep.conversation = bad_conv_base;
        ep.label = api_base.clone();
        ep.quick_message = api_base.clone();
        ep.board = api_base.clone();
        ep.cloud = api_base.clone();
        client
            .set_session_credentials("222135".into(), "sek_sync".into(), enk, Some(ep), None)
            .unwrap();
        client.state.write().send2me_id = Some("222135".into());

        client
            .get_archived_convs()
            .await
            .expect("get_archived_convs must route to Label domain, not Conversation (404)");
        client
            .update_archived_convs(json!([]), 1, 0)
            .await
            .expect("update_archived_convs must route to Label domain, not Conversation (404)");
        client.list_quick_messages(0, Language::Vietnamese).await.unwrap();
        client.list_quick_messages(0, Language::English).await.unwrap();
        client
            .list_personal_todos("", 0, 50, json!({ "role": "all" }))
            .await
            .unwrap();
        client.get_cloud_recent("222135", "0", 30).await.unwrap();

        bad_conv_srv.abort();
        api_srv.abort();

        let reqs = recorded.lock().unwrap().clone();
        let arch = reqs
            .iter()
            .find(|(p, _)| p == "/api/archivedchat/list")
            .expect("missing /api/archivedchat/list");
        assert_eq!(arch.1["version"].as_i64(), Some(0));

        let qms: Vec<&Value> = reqs
            .iter()
            .filter(|(p, _)| p == "/api/quickmessage/list")
            .map(|(_, v)| v)
            .collect();
        assert_eq!(qms[0]["lang"].as_i64(), Some(0), "VI lang must be integer 0, got {}", qms[0]["lang"]);
        assert_eq!(qms[1]["lang"].as_i64(), Some(1), "EN lang must be integer 1, got {}", qms[1]["lang"]);

        let todo = reqs
            .iter()
            .find(|(p, _)| p == "/api/board/personal/list")
            .expect("missing /api/board/personal/list");
        assert!(
            todo.1["queries"].is_string(),
            "queries must be a JSON-encoded string, got {}",
            todo.1["queries"]
        );
        assert_eq!(todo.1["type"].as_i64(), Some(1), "TODO_TYPE.TODO must be 1");

        let cloud = reqs
            .iter()
            .find(|(p, _)| p == "/api/cm/getrecentv2")
            .expect("missing /api/cm/getrecentv2");
        assert_eq!(cloud.1["imei"].as_str(), Some("imei-sync-test"));
        assert!(cloud.1["msgIds"].is_array());
        assert_eq!(cloud.1["isOA"].as_i64(), Some(1));
    }

    #[tokio::test]
    #[ignore = "live network check against wss://ws1-msg.chat.zalo.me"]
    async fn test_live_ws_zalo_bare_origin_upgrades_past_501() {
        let (handle, mut rx) = socket::spawn_socket_engine(socket::SocketConfig {
            ws_urls: vec!["wss://ws1-msg.chat.zalo.me".into()],
            cookie_header: "zpw_sek=test.123456.a0.abcdef123456".into(),
            domain: "zalo.me".into(),
            ping_interval_secs: 60,
            max_retries: Some(0),
        });
        let ev = tokio::time::timeout(Duration::from_secs(8), rx.recv())
            .await
            .expect("timed out connecting to live wss://ws1-msg.chat.zalo.me")
            .expect("socket stream ended unexpectedly");
        handle.shutdown();
        assert!(
            matches!(ev, RealtimeEvent::Connected { .. }),
            "expected live wss://ws1-msg.chat.zalo.me to complete 101 WebSocket upgrade, got: {ev:?}"
        );
    }

    #[tokio::test]
    async fn test_detached_logout_preserves_new_session_and_sends_old_cookie() {
        use reqwest::cookie::CookieStore;
        use reqwest::Url;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_http = format!("http://{addr}");
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<(String, String)>();

        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                if let Some((_method, target, headers, _body)) = read_full_http_request(&mut sock).await {
                    let path = target.split('?').next().unwrap_or("").to_string();
                    let cookie = headers.get("cookie").cloned().unwrap_or_default();
                    let _ = seen_tx.send((path, cookie));
                    let body = r#"{"error_code":0,"error_message":"Logged out"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: zpw_sek=; Path=/; Max-Age=0\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let client = ZaloApiClient::new("zalo.me", "imei-detached-logout".into(), "Linux".into()).unwrap();
        client.override_endpoints(all_endpoints_to(&base_http));
        client.set_app_cookie("old_sek");

        let detached = client
            .prepare_detached_logout()
            .expect("expected detached logout snapshot for active session");

        client.clear_session();
        client.set_app_cookie("new_sek");

        let res = client.send_detached_logout(detached).await.unwrap();
        assert_eq!(res["error_code"].as_i64(), Some(0));

        let (path, sent_cookie) = tokio::time::timeout(Duration::from_secs(2), seen_rx)
            .await
            .expect("timed out waiting for detached logout request")
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(1), srv).await;

        assert_eq!(path, "/api/login/logOut");
        assert!(
            sent_cookie.contains("zpw_sek=old_sek"),
            "detached logout must send old cookie, got: {sent_cookie:?}"
        );
        assert!(
            !sent_cookie.contains("new_sek"),
            "detached logout must not send new session cookie, got: {sent_cookie:?}"
        );
        assert!(
            client.cookie_header_for_ws().contains("zpw_sek=new_sek"),
            "detached logout must preserve new_sek in cookies_map, got: {:?}",
            client.cookie_header_for_ws()
        );
        let jar_hdr = client
            .cookie_jar
            .cookies(&Url::parse("https://wpa.zalo.me/api/login/getLoginInfo").unwrap())
            .expect("expected new_sek preserved in cookie_jar");
        assert!(
            jar_hdr.to_str().unwrap().contains("zpw_sek=new_sek"),
            "detached logout must preserve new_sek in cookie_jar, got: {jar_hdr:?}"
        );
    }

    #[tokio::test]
    async fn test_repro_get_cloud_old_sends_is_oa_and_imei() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        use serde_json::Value;
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::crypto::ZpwSekCipher;
        use zalo_protocol::endpoints::ServiceEndpoints;

        let enk = B64.encode([0x51u8; 32]);
        let cipher_srv = ZpwSekCipher::from_base64(&enk).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_base = format!("http://{}", listener.local_addr().unwrap());
        let recorded: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_srv = recorded.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let Some((_method, path_q, _hdrs, _body)) = read_full_http_request(&mut sock).await
                else {
                    continue;
                };
                let (path, qs) = path_q.split_once('?').unwrap_or((&path_q, ""));
                let q = parse_kv_pairs(qs);
                let dec = q
                    .get("params")
                    .and_then(|ep| cipher_srv.decode_aes(ep).ok())
                    .and_then(|pt| serde_json::from_str::<Value>(&pt).ok())
                    .unwrap_or(Value::Null);
                rec_srv.lock().unwrap().push((path.to_string(), dec));

                let ok_body = r#"{"error_code":0,"error_message":"Successful.","data":{}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    ok_body.len(),
                    ok_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = ZaloApiClient::new("zalo.me", "imei-cloud-old".into(), "Linux".into()).unwrap();
        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        ep.cloud = api_base;
        client
            .set_session_credentials("222135".into(), "sek_u1".into(), enk, Some(ep), None)
            .unwrap();
        client.set_send2me_id(Some("222135".into()));

        client.get_cloud_old("222135", "0", 30).await.unwrap();
        srv.abort();

        let reqs = recorded.lock().unwrap().clone();
        let cloud_old = reqs
            .iter()
            .find(|(p, _)| p == "/api/cm/getoldv2")
            .expect("missing /api/cm/getoldv2");
        assert_eq!(cloud_old.1["imei"].as_str(), Some("imei-cloud-old"));
        assert_eq!(cloud_old.1["isOA"].as_i64(), Some(1));
        assert_eq!(cloud_old.1["msgIds"], serde_json::json!([]));
    }

    #[tokio::test]
    async fn test_repro_send_photo_and_async_file_msg_route_to_file_domain() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        use serde_json::{json, Value};
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::crypto::ZpwSekCipher;
        use zalo_protocol::endpoints::ServiceEndpoints;

        let enk = B64.encode([0x52u8; 32]);
        let cipher_srv = ZpwSekCipher::from_base64(&enk).unwrap();

        let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_base = format!("http://{}", bad_listener.local_addr().unwrap());
        let bad_hits: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let bad_hits_srv = bad_hits.clone();
        let bad_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = bad_listener.accept().await else {
                    break;
                };
                let Some((_method, path_q, _hdrs, _body)) = read_full_http_request(&mut sock).await
                else {
                    continue;
                };
                let path = path_q.split('?').next().unwrap_or("").to_string();
                bad_hits_srv.lock().unwrap().push(path);
                let _ = sock
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found")
                    .await;
            }
        });

        let file_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let file_base = format!("http://{}", file_listener.local_addr().unwrap());
        let recorded: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_srv = recorded.clone();
        let file_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = file_listener.accept().await else {
                    break;
                };
                let Some((_method, path_q, _hdrs, body)) = read_full_http_request(&mut sock).await
                else {
                    continue;
                };
                let (path, qs) = path_q.split_once('?').unwrap_or((&path_q, ""));
                let q = parse_kv_pairs(qs);
                let form = parse_kv_pairs(&body);
                let enc_param = form.get("params").or_else(|| q.get("params"));
                let dec = enc_param
                    .and_then(|ep| cipher_srv.decode_aes(ep).ok())
                    .and_then(|pt| serde_json::from_str::<Value>(&pt).ok())
                    .unwrap_or(Value::Null);
                rec_srv.lock().unwrap().push((path.to_string(), dec));

                let ok_body = r#"{"error_code":0,"error_message":"Successful.","data":{}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    ok_body.len(),
                    ok_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = ZaloApiClient::new("zalo.me", "imei-file-dom".into(), "Linux".into()).unwrap();
        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        ep.chat = bad_base.clone();
        ep.group = bad_base;
        ep.file = file_base;
        client
            .set_session_credentials("222135".into(), "sek_u1".into(), enk, Some(ep), None)
            .unwrap();

        client
            .send_photo("333444", false, json!({ "photoId": "p1" }), 1001)
            .await
            .expect("send_photo 1:1 must hit ServiceDomain::File");
        client
            .send_photo("g888001", true, json!({ "photoId": "p2" }), 1002)
            .await
            .expect("send_photo group must hit ServiceDomain::File");
        client
            .send_async_file_msg("333444", false, json!({ "fileId": "f1" }), 1003)
            .await
            .expect("send_async_file_msg 1:1 must hit ServiceDomain::File");
        client
            .send_async_file_msg("g888001", true, json!({ "fileId": "f2" }), 1004)
            .await
            .expect("send_async_file_msg group must hit ServiceDomain::File");

        bad_srv.abort();
        file_srv.abort();

        assert!(
            bad_hits.lock().unwrap().is_empty(),
            "photo/file commits must not route to Chat/Group: {:?}",
            bad_hits.lock().unwrap()
        );
        let reqs = recorded.lock().unwrap().clone();
        assert!(reqs.iter().any(|(p, _)| p == "/api/message/photo_original/send"));
        assert!(reqs.iter().any(|(p, _)| p == "/api/group/photo_original/send"));
        assert!(reqs.iter().any(|(p, _)| p == "/api/message/asyncfile/msg"));
        assert!(reqs.iter().any(|(p, _)| p == "/api/group/asyncfile/msg"));
    }

    #[tokio::test]
    async fn test_repro_send_reaction_canonical_shortcode_and_angry_type_20() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        use serde_json::Value;
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::crypto::ZpwSekCipher;
        use zalo_protocol::endpoints::ServiceEndpoints;

        let enk = B64.encode([0x53u8; 32]);
        let cipher_srv = ZpwSekCipher::from_base64(&enk).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_base = format!("http://{}", listener.local_addr().unwrap());
        let recorded: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_srv = recorded.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let Some((_method, _path_q, _hdrs, body)) = read_full_http_request(&mut sock).await
                else {
                    continue;
                };
                let form = parse_kv_pairs(&body);
                if let Some(ep) = form.get("params") {
                    if let Ok(pt) = cipher_srv.decode_aes(ep) {
                        if let Ok(val) = serde_json::from_str::<Value>(&pt) {
                            rec_srv.lock().unwrap().push(val);
                        }
                    }
                }
                let ok_body = r#"{"error_code":0,"error_message":"Successful.","data":{}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    ok_body.len(),
                    ok_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = ZaloApiClient::new("zalo.me", "imei-react".into(), "Linux".into()).unwrap();
        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        ep.reaction = api_base;
        client
            .set_session_credentials("222135".into(), "sek_u1".into(), enk, Some(ep), None)
            .unwrap();

        client
            .send_reaction("333444", false, "555001", "1733600001", "😡")
            .await
            .unwrap();
        client
            .send_reaction("333444", false, "555001", "1733600001", "❤️")
            .await
            .unwrap();
        client
            .send_reaction("333444", false, "555001", "1733600001", "")
            .await
            .unwrap();
        srv.abort();

        let reacts: Vec<Value> = recorded
            .lock()
            .unwrap()
            .iter()
            .map(|v| {
                let raw_inner = v["react_list"][0]["message"].as_str().unwrap();
                serde_json::from_str::<Value>(raw_inner).unwrap()
            })
            .collect();
        assert_eq!(reacts.len(), 3);
        assert_eq!(reacts[0]["rIcon"].as_str(), Some(":-h"));
        assert_eq!(reacts[0]["rType"].as_i64(), Some(20));
        assert_eq!(reacts[1]["rIcon"].as_str(), Some("/-heart"));
        assert_eq!(reacts[1]["rType"].as_i64(), Some(5));
        assert_eq!(reacts[2]["rIcon"].as_str(), Some(""));
        assert_eq!(reacts[2]["rType"].as_i64(), Some(-1));
    }

    #[test]
    fn test_repro_parse_structured_content_hd_raw_thumb_url_and_photo_group() {
        use serde_json::json;
        use zalo_protocol::constants::msg_type;

        let photo_msg = socket::parse_push_message(
            &json!({
                "msgId": "ph_hd_1",
                "uidFrom": "333444",
                "idTo": "222135",
                "msgType": "chat.photo",
                "content": {
                    "href": "",
                    "params": "{\"hd\":\"https://cdn.zalo.me/hd_photo.jpg\",\"thumbUrl\":\"https://cdn.zalo.me/thumb_photo.jpg\",\"width\":1600,\"height\":900}"
                },
                "ts": 1733600001000i64
            }),
            false,
            Some("222135"),
            Some("222135"),
        )
        .unwrap();
        let att = photo_msg.attachment.expect("photo attachment");
        assert_eq!(att.url.as_deref(), Some("https://cdn.zalo.me/hd_photo.jpg"));
        assert_eq!(
            att.thumb_url.as_deref(),
            Some("https://cdn.zalo.me/thumb_photo.jpg")
        );

        let group_photo = socket::parse_push_message(
            &json!({
                "msgId": "ph_grp_1",
                "uidFrom": "333444",
                "idTo": "222135",
                "msgType": msg_type::PHOTO_GROUP,
                "content": {
                    "params": "{\"rawUrl\":\"https://cdn.zalo.me/raw_grp.jpg\"}"
                },
                "ts": 1733600002000i64
            }),
            false,
            Some("222135"),
            Some("222135"),
        )
        .unwrap();
        let gatt = group_photo
            .attachment
            .expect("PHOTO_GROUP must produce an image attachment");
        assert_eq!(gatt.mime_type, "image/jpeg");
        assert_eq!(gatt.url.as_deref(), Some("https://cdn.zalo.me/raw_grp.jpg"));
    }

    #[tokio::test]
    async fn test_multipart_photo_voice_and_reaction_for_msg_wire_parity() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        use serde_json::Value;
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::constants::{cli_msg_type, msg_type};
        use zalo_protocol::crypto::ZpwSekCipher;
        use zalo_protocol::endpoints::ServiceEndpoints;

        assert_eq!(canonical_reaction(""), ("", -1));
        assert_eq!(canonical_reaction("❤️"), ("/-heart", 5));
        assert_eq!(canonical_reaction("❤"), ("/-heart", 5));
        assert_eq!(canonical_reaction("👍"), ("/-strong", 3));
        assert_eq!(canonical_reaction("😄"), (":>", 0));
        assert_eq!(canonical_reaction("😮"), (":o", 32));
        assert_eq!(canonical_reaction("😢"), (":-((", 2));
        assert_eq!(canonical_reaction("😡"), (":-h", 20));
        assert_eq!(canonical_reaction("😠"), (":-h", 20));
        assert_eq!(canonical_reaction("unknown"), ("/-heart", 5));

        let enk = B64.encode([0x54u8; 32]);
        let cipher_srv = ZpwSekCipher::from_base64(&enk).unwrap();

        let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_base = format!("http://{}", bad_listener.local_addr().unwrap());
        let bad_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = bad_listener.accept().await else {
                    break;
                };
                let _ = read_full_http_request(&mut sock).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found")
                    .await;
            }
        });

        #[derive(Debug, Clone)]
        struct Captured {
            path: String,
            query: std::collections::HashMap<String, String>,
            params: Value,
            body: String,
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_base = format!("http://{}", listener.local_addr().unwrap());
        let recorded: Arc<Mutex<Vec<Captured>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_srv = recorded.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let Some((_method, path_q, _hdrs, body)) = read_full_http_request(&mut sock).await
                else {
                    continue;
                };
                let (path, qs) = path_q.split_once('?').unwrap_or((&path_q, ""));
                let q = parse_kv_pairs(qs);
                let form = parse_kv_pairs(&body);
                let enc_param = form.get("params").or_else(|| q.get("params"));
                let dec = enc_param
                    .and_then(|ep| cipher_srv.decode_aes(ep).ok())
                    .and_then(|pt| serde_json::from_str::<Value>(&pt).ok())
                    .unwrap_or(Value::Null);
                rec_srv.lock().unwrap().push(Captured {
                    path: path.to_string(),
                    query: q,
                    params: dec,
                    body,
                });

                let ok_body = r#"{"error_code":0,"error_message":"Successful.","data":{"msgId":"999"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    ok_body.len(),
                    ok_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = ZaloApiClient::new("zalo.me", "imei-mp-test".into(), "Linux".into()).unwrap();
        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        ep.chat = bad_base.clone();
        ep.group = bad_base;
        ep.file = api_base.clone();
        ep.reaction = api_base;
        client
            .set_session_credentials("222135".into(), "sek_mp".into(), enk, Some(ep), None)
            .unwrap();

        client
            .send_photo_multipart("333444", false, "pic.jpg", b"JPEGDATA".to_vec(), 800, 600, "cap", 5001)
            .await
            .unwrap();
        client
            .send_photo_multipart("g888001", true, "gpic.jpg", b"GJPEG".to_vec(), 640, 480, "gcap", 5002)
            .await
            .unwrap();
        client
            .send_voice_multipart("333444", false, "v.mp3", b"MP3DATA".to_vec(), 5003)
            .await
            .unwrap();
        client
            .send_voice_multipart("g888001", true, "gv.mp3", b"GMP3".to_vec(), 5004)
            .await
            .unwrap();

        client
            .send_reaction_for_msg("333444", false, "7001", "1733600001", msg_type::PHOTO, "😡")
            .await
            .unwrap();
        client
            .send_reaction_for_msg("333444", false, "7001", "1733600001", msg_type::PHOTO, "")
            .await
            .unwrap();

        bad_srv.abort();
        srv.abort();

        let reqs = recorded.lock().unwrap().clone();
        let find = |path: &str| {
            reqs.iter()
                .find(|r| r.path == path)
                .unwrap_or_else(|| panic!("missing {path}"))
        };

        let ph1 = find("/api/message/photo");
        assert_eq!(ph1.query.get("type").map(|s| s.as_str()), Some("2"));
        assert!(ph1.body.contains("name=\"fileContent\""));
        assert_eq!(ph1.params["toid"], "333444");
        assert_eq!(ph1.params["width"], 800);
        assert_eq!(ph1.params["height"], 600);
        assert_eq!(ph1.params["desc"], "cap");
        assert_eq!(ph1.params["clientId"], 5001);
        assert!(
            ph1.params.get("imei").is_none(),
            "send_photo_multipart must omit extraneous imei"
        );
        assert_eq!(ph1.params["ttl"], 0);

        let phg = find("/api/group/sendpt");
        assert_eq!(phg.query.get("type").map(|s| s.as_str()), Some("11"));
        assert!(phg.body.contains("name=\"fileContent\""));
        assert_eq!(phg.params["grid"], "888001");
        assert_eq!(phg.params["visibility"], 0);
        assert_eq!(phg.params["width"], 640);
        assert_eq!(phg.params["height"], 480);

        let v1 = find("/api/message/voicemp3");
        assert_eq!(v1.query.get("type").map(|s| s.as_str()), Some("2"));
        assert_eq!(v1.query.get("nretry").map(|s| s.as_str()), Some("0"));
        assert!(v1.body.contains("name=\"fileContent\""));
        assert_eq!(v1.params["toid"], "333444");
        assert_eq!(v1.params["clientId"], "5003");
        assert!(v1.params.get("imei").is_none());
        assert!(v1.params.get("ttl").is_none());

        let vg = find("/api/group/sendmp3");
        assert_eq!(vg.query.get("type").map(|s| s.as_str()), Some("11"));
        assert_eq!(vg.query.get("nretry").map(|s| s.as_str()), Some("0"));
        assert!(vg.body.contains("name=\"fileContent\""));
        assert_eq!(vg.params["grid"], "888001");
        assert_eq!(vg.params["clientId"], "5004");
        assert!(vg.params.get("imei").is_none());
        assert!(vg.params.get("ttl").is_none());

        let reacts: Vec<Value> = reqs
            .iter()
            .filter(|r| r.path == "/api/message/reaction")
            .map(|r| {
                let raw_inner = r.params["react_list"][0]["message"].as_str().unwrap();
                serde_json::from_str::<Value>(raw_inner).unwrap()
            })
            .collect();
        assert_eq!(reacts.len(), 2);
        assert_eq!(reacts[0]["rIcon"].as_str(), Some(":-h"));
        assert_eq!(reacts[0]["rType"].as_i64(), Some(20));
        assert_eq!(
            reacts[0]["rMsg"][0]["msgType"].as_i64(),
            Some(cli_msg_type::from_msg_type(msg_type::PHOTO) as i64)
        );
        assert_eq!(reacts[1]["rIcon"].as_str(), Some(""));
        assert_eq!(reacts[1]["rType"].as_i64(), Some(-1));
        assert_eq!(
            reacts[1]["rMsg"][0]["msgType"].as_i64(),
            Some(cli_msg_type::from_msg_type(msg_type::PHOTO) as i64)
        );
    }

    #[tokio::test]
    async fn test_repro_cloud_recent_and_old_require_nretry_zero() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::endpoints::ServiceEndpoints;

        let enk = B64.encode([0x61u8; 32]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_base = format!("http://{}", listener.local_addr().unwrap());
        let recorded: Arc<Mutex<Vec<(String, std::collections::HashMap<String, String>)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let rec_srv = recorded.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let Some((_method, path_q, _hdrs, _body)) = read_full_http_request(&mut sock).await
                else {
                    continue;
                };
                let (path, qs) = path_q.split_once('?').unwrap_or((&path_q, ""));
                let q = parse_kv_pairs(qs);
                let has_nretry = q.get("nretry").map(|s| s.as_str()) == Some("0");
                rec_srv.lock().unwrap().push((path.to_string(), q));

                let body = if has_nretry {
                    r#"{"error_code":0,"error_message":"Successful.","data":{"groupMsgs":[]}}"#
                } else {
                    r#"{"error_code":604,"error_message":"Invalid nretry"}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = ZaloApiClient::new("zalo.me", "imei-cloud-nretry".into(), "Linux".into()).unwrap();
        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        ep.cloud = api_base;
        client
            .set_session_credentials("222135".into(), "sek_c1".into(), enk, Some(ep), None)
            .unwrap();
        client.set_send2me_id(Some("222135".into()));

        let recent = client.get_cloud_recent("222135", "0", 30).await.unwrap();
        let old = client.get_cloud_old("222135", "0", 30).await.unwrap();
        srv.abort();

        assert_eq!(recent["error_code"].as_i64(), Some(0), "get_cloud_recent failed without nretry=0: {recent}");
        assert_eq!(old["error_code"].as_i64(), Some(0), "get_cloud_old failed without nretry=0: {old}");
        let reqs = recorded.lock().unwrap().clone();
        let rec_q = reqs.iter().find(|(p, _)| p == "/api/cm/getrecentv2").unwrap();
        assert_eq!(rec_q.1.get("nretry").map(|s| s.as_str()), Some("0"));
        let old_q = reqs.iter().find(|(p, _)| p == "/api/cm/getoldv2").unwrap();
        assert_eq!(old_q.1.get("nretry").map(|s| s.as_str()), Some("0"));
    }

    #[tokio::test]
    async fn test_repro_encrypted_http_checks_status_and_warns_on_decrypt_failure() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        use serde_json::json;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::endpoints::{ServiceDomain, ServiceEndpoints};

        struct WarnCounter(Arc<AtomicUsize>);
        impl tracing::Subscriber for WarnCounter {
            fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
                *metadata.level() <= tracing::Level::WARN
            }
            fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
            fn event(&self, event: &tracing::Event<'_>) {
                if *event.metadata().level() == tracing::Level::WARN {
                    self.0.fetch_add(1, Ordering::Relaxed);
                }
            }
            fn enter(&self, _span: &tracing::span::Id) {}
            fn exit(&self, _span: &tracing::span::Id) {}
        }

        let enk = B64.encode([0x62u8; 32]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_base = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let Some((_method, path_q, _hdrs, _body)) = read_full_http_request(&mut sock).await
                else {
                    continue;
                };
                let path = path_q.split('?').next().unwrap_or("");
                let (status, ctype, body) = match path {
                    "/api/err/html" => ("502 Bad Gateway", "text/html", "<html>Bad Gateway</html>"),
                    "/api/err/json" => ("500 Internal Server Error", "application/json", r#"{"error_code":500,"error_message":"boom"}"#),
                    "/api/err/postq" => ("503 Service Unavailable", "text/plain", "overloaded"),
                    _ => ("200 OK", "application/json", r#"{"error_code":0,"data":"not_valid_base64!!!"}"#),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = ZaloApiClient::new("zalo.me", "imei-http-err".into(), "Linux".into()).unwrap();
        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        ep.chat = api_base.clone();
        ep.file = api_base;
        client
            .set_session_credentials("222135".into(), "sek_e".into(), enk, Some(ep), None)
            .unwrap();

        let err_get = client
            .call_encrypted_get(ServiceDomain::Chat, "/api/err/html", &json!({}))
            .await
            .expect_err("502 HTML on GET must fail");
        assert!(
            err_get.to_string().contains("502"),
            "GET non-2xx error must report HTTP status, got: {err_get}"
        );

        let err_post = client
            .call_encrypted_post(ServiceDomain::Chat, "/api/err/json", &json!({}))
            .await
            .expect_err("500 JSON on POST must fail before resp.json()");
        assert!(
            err_post.to_string().contains("500"),
            "POST non-2xx error must report HTTP status, got: {err_post}"
        );

        let err_postq = client
            .call_encrypted_post_query(ServiceDomain::Chat, "/api/err/postq", &json!({}), &[])
            .await
            .expect_err("503 on POST query must fail");
        assert!(
            err_postq.to_string().contains("503"),
            "POST query non-2xx error must report HTTP status, got: {err_postq}"
        );

        let warn_count = Arc::new(AtomicUsize::new(0));
        let sub = WarnCounter(warn_count.clone());
        tracing::subscriber::with_default(sub, || {
            assert!(
                client
                    .decrypt_if_needed(
                        "/api/bad/cipher",
                        json!({ "error_code": 0, "data": "not_valid_base64!!!" }),
                    )
                    .is_err(),
                "decrypt_if_needed must return Err on corrupt ciphertext"
            );
            let bad_json_ct = client.encode_sek_str("not-json-at-all").unwrap();
            assert!(
                client
                    .decrypt_if_needed(
                        "/api/bad/json",
                        json!({ "error_code": 0, "data": bad_json_ct }),
                    )
                    .is_err(),
                "decrypt_if_needed must return Err on invalid decrypted JSON"
            );
        });
        assert!(
            warn_count.load(Ordering::Relaxed) >= 2,
            "decrypt_if_needed must emit tracing::warn! on decrypt and JSON parse failures, got {}",
            warn_count.load(Ordering::Relaxed)
        );
        srv.abort();
    }

    #[tokio::test]
    async fn test_repro_send_wire_parity_nretry_quote_link_and_photo_multipart() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        use serde_json::{json, Value};
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::constants::msg_type;
        use zalo_protocol::crypto::ZpwSekCipher;
        use zalo_protocol::models::QuoteRef;

        let enk = B64.encode([0x63u8; 32]);
        let cipher_srv = ZpwSekCipher::from_base64(&enk).unwrap();

        #[derive(Debug, Clone)]
        struct ReqLog {
            path: String,
            query: std::collections::HashMap<String, String>,
            params: Value,
            body: String,
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_base = format!("http://{}", listener.local_addr().unwrap());
        let recorded: Arc<Mutex<Vec<ReqLog>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_srv = recorded.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let Some((_method, path_q, _hdrs, body)) = read_full_http_request(&mut sock).await
                else {
                    continue;
                };
                let (path, qs) = path_q.split_once('?').unwrap_or((&path_q, ""));
                let q = parse_kv_pairs(qs);
                let form = parse_kv_pairs(&body);
                let enc_param = form.get("params").or_else(|| q.get("params"));
                let dec = enc_param
                    .and_then(|ep| cipher_srv.decode_aes(ep).ok())
                    .and_then(|pt| serde_json::from_str::<Value>(&pt).ok())
                    .unwrap_or(Value::Null);
                rec_srv.lock().unwrap().push(ReqLog {
                    path: path.to_string(),
                    query: q,
                    params: dec,
                    body,
                });

                let ok_body = r#"{"error_code":0,"error_message":"Successful.","data":{"msgId":"123"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    ok_body.len(),
                    ok_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = ZaloApiClient::new("zalo.me", "imei-send-parity".into(), "Linux".into()).unwrap();
        client
            .set_session_credentials(
                "222135".into(),
                "sek_sp".into(),
                enk,
                Some(all_endpoints_to(&api_base)),
                None,
            )
            .unwrap();

        client.send_text_with_ttl("333444", false, "hi", 101, 0).await.unwrap();
        client.send_text_with_ttl("g888001", true, "hi grp", 102, 0).await.unwrap();

        let text_quote = QuoteRef {
            msg_id: "q1".into(),
            cli_msg_id: "cq1".into(),
            from_uid: "333444".into(),
            sender_name: "An".into(),
            preview: "Hello".into(),
            msg_type: msg_type::TEXT,
            ts_ms: 1733600000000,
        };
        let photo_quote = QuoteRef {
            msg_id: "q2".into(),
            cli_msg_id: "cq2".into(),
            from_uid: "333444".into(),
            sender_name: "An".into(),
            preview: "Photo".into(),
            msg_type: msg_type::PHOTO,
            ts_ms: 1733600000001,
        };
        client.send_quote("333444", false, "reply text", &text_quote, 103).await.unwrap();
        client.send_quote("g888001", true, "reply photo", &photo_quote, 104).await.unwrap();
        client.send_sticker("333444", false, 10, 2, 3, 105).await.unwrap();
        client.send_sticker("g888001", true, 11, 2, 3, 106).await.unwrap();
        client.send_mention("g888001", "@An hi", json!([{"uid":"333444","pos":0,"len":3}]), 107).await.unwrap();
        client
            .send_link("333444", false, "https://rust-lang.org", "https://rust-lang.org", "Rust", "Lang", "", 108)
            .await
            .unwrap();
        client
            .send_link("g888001", true, "https://rust-lang.org", "https://rust-lang.org", "Rust", "Lang", "", 109)
            .await
            .unwrap();
        client
            .send_e2ee_message_1_1("333444", &[json!({"toId":"333444","message":"CT"})], 110)
            .await
            .unwrap();
        client.send_e2ee_message_group("g888001", "GRP_CT", 111).await.unwrap();
        client
            .send_photo_multipart("333444", false, "shot.png", b"PNG".to_vec(), 100, 100, "", 112)
            .await
            .unwrap();
        client
            .send_photo_multipart("g888001", true, "anim.webp", b"WEBP".to_vec(), 100, 100, "", 113)
            .await
            .unwrap();
        srv.abort();

        let reqs = recorded.lock().unwrap().clone();
        let find = |path: &str| {
            reqs.iter()
                .find(|r| r.path == path)
                .unwrap_or_else(|| panic!("missing request {path}"))
        };

        for path in [
            "/api/message/sms",
            "/api/group/sendmsg",
            "/api/message/quote",
            "/api/group/quote",
            "/api/message/sticker",
            "/api/group/sticker",
            "/api/group/mention",
            "/api/message/link",
            "/api/group/sendlink",
            "/api/e2ee/pc/message/sms",
            "/api/e2ee/pc/group/sms",
            "/api/message/photo",
            "/api/group/sendpt",
        ] {
            let r = find(path);
            assert_eq!(
                r.query.get("nretry").map(|s| s.as_str()),
                Some("0"),
                "{path} must send &nretry=0 in query string"
            );
        }

        let qt = find("/api/message/quote");
        assert!(
            qt.params.get("qmsgAttach").is_none(),
            "TEXT quote must omit qmsgAttach, got: {}",
            qt.params
        );
        let qp = find("/api/group/quote");
        assert_eq!(qp.params["qmsgAttach"].as_str(), Some("{}"));

        let mention_req = find("/api/group/mention");
        assert_eq!(
            mention_req.params["language"].as_str(),
            Some("vi"),
            "send_mention must include language=vi"
        );

        let link1 = find("/api/message/link");
        assert_eq!(link1.params["toId"].as_str(), Some("333444"), "1:1 link must use camelCase toId");
        assert!(link1.params.get("toid").is_none(), "1:1 link must not use lowercase toid");
        assert_eq!(link1.params["mentionInfo"].as_str(), Some(""));

        let ph_png = find("/api/message/photo");
        assert!(
            ph_png.body.to_ascii_lowercase().contains("content-type: image/png"),
            "PNG photo multipart must set image/png MIME, got: {}",
            ph_png.body
        );
        assert!(ph_png.params.get("imei").is_none(), "send_photo_multipart must omit imei");

        let ph_webp = find("/api/group/sendpt");
        assert!(
            ph_webp.body.to_ascii_lowercase().contains("content-type: image/webp"),
            "WebP photo multipart must set image/webp MIME, got: {}",
            ph_webp.body
        );
        assert!(ph_webp.params.get("imei").is_none(), "group send_photo_multipart must omit imei");
    }

    #[tokio::test]
    async fn test_repro_send_post_failover_rotates_overrides_on_connect_error() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::endpoints::ServiceEndpoints;

        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let backup_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backup_base = format!("http://{}", backup_listener.local_addr().unwrap());
        let backup_srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = backup_listener.accept().await {
                if let Some((_m, _p, _h, _b)) = read_full_http_request(&mut sock).await {
                    let body = r#"{"error_code":0,"error_message":"Successful.","data":{"msgId":"backup_ok"}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let enk = B64.encode([0x64u8; 32]);
        let client = ZaloApiClient::new("zalo.me", "imei-failover".into(), "Linux".into()).unwrap();
        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        let dead_base = format!("http://{dead_addr}");
        ep.chat = dead_base.clone();
        ep.overrides
            .insert("chat".into(), vec![dead_base, backup_base]);
        client
            .set_session_credentials("222135".into(), "sek_fo".into(), enk, Some(ep), None)
            .unwrap();

        let res = client
            .send_text("333444", false, "hello failover", 5001)
            .await
            .expect("send_text must fail over to backup chat override on connect refusal");
        assert_eq!(res["data"]["msgId"].as_str(), Some("backup_ok"));
        backup_srv.abort();
    }

    #[tokio::test]
    async fn test_cloud_mget_group_members_profiles_send_gif_and_sync_apis() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        use serde_json::Value;
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::crypto::ZpwSekCipher;
        use zalo_protocol::endpoints::ServiceEndpoints;

        let enk = B64.encode([0x65u8; 32]);
        let cipher_srv = ZpwSekCipher::from_base64(&enk).unwrap();

        #[derive(Debug, Clone)]
        struct DomainReq {
            domain: &'static str,
            method: String,
            path: String,
            query: HashMap<String, String>,
            headers: HashMap<String, String>,
            params: Value,
        }
        let recorded: Arc<Mutex<Vec<DomainReq>>> = Arc::new(Mutex::new(Vec::new()));

        let spawn_domain = |label: &'static str,
                            rec: Arc<Mutex<Vec<DomainReq>>>,
                            cipher: ZpwSekCipher| async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let task = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let Some((method, path_q, headers, body)) =
                        read_full_http_request(&mut sock).await
                    else {
                        continue;
                    };
                    let (path, qs) = path_q.split_once('?').unwrap_or((&path_q, ""));
                    let q = parse_kv_pairs(qs);
                    let form = parse_kv_pairs(&body);
                    let enc_param = form.get("params").or_else(|| q.get("params"));
                    let dec = enc_param
                        .and_then(|ep| cipher.decode_aes(ep).ok())
                        .and_then(|pt| serde_json::from_str::<Value>(&pt).ok())
                        .unwrap_or(Value::Null);
                    rec.lock().unwrap().push(DomainReq {
                        domain: label,
                        method,
                        path: path.to_string(),
                        query: q,
                        headers,
                        params: dec,
                    });
                    let ok_body = r#"{"error_code":0,"error_message":"Successful.","data":{"ok":true}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        ok_body.len(),
                        ok_body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
            (base, task)
        };

        let (cloud_base, t1) = spawn_domain("cloud", recorded.clone(), cipher_srv.clone()).await;
        let (profile_base, t2) = spawn_domain("profile", recorded.clone(), cipher_srv.clone()).await;
        let (file_base, t3) = spawn_domain("file", recorded.clone(), cipher_srv.clone()).await;
        let (auth_base, t4) = spawn_domain("auth", recorded.clone(), cipher_srv).await;

        let client = ZaloApiClient::new("zalo.me", "imei-new-apis".into(), "Linux".into()).unwrap();
        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        ep.cloud = cloud_base;
        ep.profile = profile_base;
        ep.file = file_base;
        ep.auth = auth_base;
        client
            .set_session_credentials("222135".into(), "sek_na".into(), enk, Some(ep), None)
            .unwrap();

        client
            .get_cloud_mget(&["g9001".into(), "9002".into()])
            .await
            .unwrap();
        client
            .get_group_members_profiles(&["u1_1".into(), "u2_3".into()])
            .await
            .unwrap();
        client
            .send_gif(
                "333444",
                false,
                "https://cdn.zalo.me/g.gif",
                "https://cdn.zalo.me/t.jpg",
                320,
                240,
                "haha",
                7001,
            )
            .await
            .unwrap();
        client
            .send_gif(
                "g888001",
                true,
                "https://cdn.zalo.me/g2.gif",
                "https://cdn.zalo.me/t2.jpg",
                200,
                200,
                "",
                7002,
            )
            .await
            .unwrap();
        client.request_transfer_sync().await.unwrap();
        client.confirm_sync_msg("sync_abc").await.unwrap();

        t1.abort();
        t2.abort();
        t3.abort();
        t4.abort();

        let reqs = recorded.lock().unwrap().clone();
        let find = |path: &str| {
            reqs.iter()
                .find(|r| r.path == path)
                .unwrap_or_else(|| panic!("missing {path}"))
        };

        let mget = find("/api/cm/mget");
        assert_eq!(mget.domain, "cloud");
        assert_eq!(mget.method, "GET");
        assert_eq!(mget.params["groupIds"].as_str(), Some("9001,9002"));
        assert!(
            mget.params.get("imei").is_none(),
            "get_cloud_mget must send only groupIds without extra imei"
        );
        assert_eq!(mget.query.get("nretry").map(|s| s.as_str()), Some("0"));
        assert_eq!(mget.headers.get("nretry").map(|s| s.as_str()), Some("0"));

        let members = find("/api/social/group/members");
        assert_eq!(members.domain, "profile");
        assert_eq!(members.method, "POST");
        assert_eq!(
            members.params,
            serde_json::json!({ "friend_pversion_map": ["u1_1", "u2_3"] }),
            "get_group_members_profiles must send ONLY friend_pversion_map"
        );

        let gif1 = find("/api/message/gif");
        assert_eq!(gif1.domain, "file");
        assert_eq!(gif1.method, "POST");
        assert!(gif1.query.contains_key("params"));
        assert_eq!(gif1.query.get("nretry").map(|s| s.as_str()), Some("0"));
        assert_eq!(gif1.params["toid"].as_str(), Some("333444"));
        assert_eq!(gif1.params["href"].as_str(), Some("https://cdn.zalo.me/g.gif"));
        assert_eq!(gif1.params["thumb"].as_str(), Some("https://cdn.zalo.me/t.jpg"));
        assert_eq!(gif1.params["width"].as_u64(), Some(320));
        assert_eq!(gif1.params["height"].as_u64(), Some(240));
        assert_eq!(gif1.params["msg"].as_str(), Some("haha"));
        assert_eq!(gif1.params["clientId"].as_str(), Some("7001"));
        assert_eq!(gif1.params["type"].as_i64(), Some(0));
        assert_eq!(gif1.params["contentId"].as_i64(), Some(0));
        assert_eq!(gif1.params["src"].as_i64(), Some(0));
        assert_eq!(gif1.params["ttl"].as_i64(), Some(0));

        let gifg = find("/api/group/gif");
        assert_eq!(gifg.domain, "file");
        assert_eq!(gifg.query.get("nretry").map(|s| s.as_str()), Some("0"));
        assert_eq!(gifg.params["grid"].as_str(), Some("888001"));
        assert_eq!(gifg.params["clientId"].as_str(), Some("7002"));

        let tsync = find("/api/transfer-sync-v2/request-sync");
        assert_eq!(tsync.domain, "file");
        assert_eq!(tsync.method, "GET", "request_transfer_sync must use GET");
        assert!(tsync.query.contains_key("params"));
        assert!(
            tsync.params.get("reqId").and_then(|v| v.as_i64()).is_some(),
            "request_transfer_sync must include reqId: {}",
            tsync.params
        );
        assert!(
            tsync.params.get("data").is_some(),
            "request_transfer_sync must include data: {}",
            tsync.params
        );
        assert!(tsync.params.get("imei").is_none());

        let csync = find("/api/syncmsg/confirm");
        assert_eq!(csync.domain, "auth");
        assert_eq!(csync.params["syncId"].as_str(), Some("sync_abc"));
        assert_eq!(csync.params["imei"].as_str(), Some("imei-new-apis"));
    }

    #[tokio::test]
    async fn test_socket_handle_request_mobile_sync_sends_590_and_592_and_safe_when_disconnected() {
        use futures_util::{SinkExt, StreamExt};
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::Message as WsMsg;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (frames_tx, frames_rx) = tokio::sync::oneshot::channel::<Vec<(i32, u8, serde_json::Value)>>();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let auth_frame = WireFrame::with_sub_cmd(
                signal_cmd::AUTHEN,
                1,
                serde_json::json!({
                    "error_code": 0,
                    "key": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0x22u8; 32]),
                    "data": { "uid": "u_sync_1" }
                }),
            );
            ws.send(WsMsg::Binary(auth_frame.encode().into())).await.unwrap();

            let mut received_frames = Vec::new();
            let deadline = tokio::time::sleep(Duration::from_secs(3));
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    msg = ws.next() => {
                        match msg {
                            Some(Ok(WsMsg::Binary(b))) if b.len() >= 4 => {
                                let raw = WireFrame::decode_raw(&b).unwrap();
                                received_frames.push((raw.cmd as i32, raw.sub_cmd, raw.data));
                                if received_frames.len() >= 2 {
                                    break;
                                }
                            }
                            Some(Ok(WsMsg::Close(_))) | None => break,
                            _ => {}
                        }
                    }
                }
            }
            let _ = frames_tx.send(received_frames);
        });

        let (handle, mut rx) = socket::spawn_socket_engine(socket::SocketConfig {
            ws_urls: vec![format!("ws://{addr}/ws")],
            cookie_header: "zpw_sek=sync".into(),
            domain: "zalo.me".into(),
            ping_interval_secs: 60,
            max_retries: Some(0),
        });

        let deadline = tokio::time::sleep(Duration::from_secs(3));
        tokio::pin!(deadline);
        let mut authed = false;
        loop {
            tokio::select! {
                _ = &mut deadline => break,
                Some(ev) = rx.recv() => {
                    if matches!(ev, RealtimeEvent::Authenticated { .. }) {
                        authed = true;
                        handle.request_mobile_sync().unwrap();
                        break;
                    }
                }
            }
        }
        assert!(authed, "expected loopback AUTHEN");
        let frames = tokio::time::timeout(Duration::from_secs(3), frames_rx)
            .await
            .expect("timed out waiting for mobile sync WS frames")
            .unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].0, signal_cmd::SYNC_MESSAGE_REQUEST);
        assert_eq!(frames[0].1, 0, "cmd 590 must use sub_cmd = 0");
        assert!(frames[0].2.get("data").is_some(), "cmd 590 must send data payload: {}", frames[0].2);
        assert_eq!(frames[1].0, signal_cmd::SYNC_MESSAGE_REQUEST_MOBILE_WAKE_UP);
        assert_eq!(frames[1].1, 0, "cmd 592 must use sub_cmd = 0");
        assert!(frames[1].2.get("reqId").is_some(), "cmd 592 must send reqId payload: {}", frames[1].2);

        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(1), server).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            handle.request_mobile_sync().is_err(),
            "request_mobile_sync must report closed socket channel cleanly without panicking"
        );
    }

    #[tokio::test]
    async fn test_repro_decrypt_string_zero_and_strict_decrypt_errors_and_voice_http_error() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        use serde_json::json;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::crypto::ZpwSekCipher;
        use zalo_protocol::endpoints::{ServiceDomain, ServiceEndpoints};

        let enk = B64.encode([0x71u8; 32]);
        let cipher_srv = ZpwSekCipher::from_base64(&enk).unwrap();
        let valid_ct = cipher_srv
            .encode_aes(r#"{"error_code":0,"data":{"msgId":"str_zero_ok"}}"#)
            .unwrap();
        let bad_json_ct = cipher_srv.encode_aes("not-valid-json").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_base = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let Some((_method, path_q, _hdrs, _body)) = read_full_http_request(&mut sock).await
                else {
                    continue;
                };
                let path = path_q.split('?').next().unwrap_or("");
                let (status, body) = match path {
                    "/api/str-zero" => (
                        "200 OK",
                        json!({ "error_code": "0", "data": valid_ct }).to_string(),
                    ),
                    "/api/bad-cipher" => (
                        "200 OK",
                        r#"{"error_code":0,"data":"not_valid_base64!!!"}"#.to_string(),
                    ),
                    "/api/bad-json" => (
                        "200 OK",
                        json!({ "error_code": 0, "data": bad_json_ct }).to_string(),
                    ),
                    "/api/message/voicemp3" => (
                        "500 Internal Server Error",
                        "voice upload upstream failure".to_string(),
                    ),
                    _ => ("200 OK", r#"{"error_code":0,"data":{}}"#.to_string()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = ZaloApiClient::new("zalo.me", "imei-dec-err".into(), "Linux".into()).unwrap();
        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        ep.chat = api_base.clone();
        ep.file = api_base;
        client
            .set_session_credentials("222135".into(), "sek_de".into(), enk, Some(ep), None)
            .unwrap();

        let ok_str_zero = client
            .call_encrypted_get(ServiceDomain::Chat, "/api/str-zero", &json!({}))
            .await
            .unwrap();
        assert_eq!(
            ok_str_zero["data"]["msgId"].as_str(),
            Some("str_zero_ok"),
            "outer string error_code \"0\" must decrypt inner ciphertext: {ok_str_zero}"
        );

        assert!(
            client
                .call_encrypted_get(ServiceDomain::Chat, "/api/bad-cipher", &json!({}))
                .await
                .is_err(),
            "corrupt AES ciphertext must return Err instead of raw outer envelope"
        );
        assert!(
            client
                .call_encrypted_post(ServiceDomain::Chat, "/api/bad-json", &json!({}))
                .await
                .is_err(),
            "invalid decrypted JSON must return Err instead of raw outer envelope"
        );
        let voice_err = client
            .send_voice_multipart("333444", false, "v.mp3", b"MP3".to_vec(), 9001)
            .await
            .expect_err("send_voice_multipart must fail on HTTP 500 via parse_json_response");
        assert!(voice_err.to_string().contains("500"));
        srv.abort();
    }

    #[tokio::test]
    async fn test_repro_4host_failover_get_and_post_on_connect_and_5xx_incrementing_nretry() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::endpoints::ServiceEndpoints;

        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_base = format!("http://{}", dead_listener.local_addr().unwrap());
        drop(dead_listener);

        let recorded: Arc<Mutex<Vec<(String, String, Option<String>, Option<String>)>>> =
            Arc::new(Mutex::new(Vec::new()));

        let spawn_status_host = |tag: &'static str,
                                 status: &'static str,
                                 body: &'static str,
                                 rec: Arc<
            Mutex<Vec<(String, String, Option<String>, Option<String>)>>,
        >| async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let task = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let Some((_m, path_q, hdrs, _b)) = read_full_http_request(&mut sock).await
                    else {
                        continue;
                    };
                    let (path, qs) = path_q.split_once('?').unwrap_or((&path_q, ""));
                    let q = parse_kv_pairs(qs);
                    rec.lock().unwrap().push((
                        tag.to_string(),
                        path.to_string(),
                        q.get("nretry").cloned(),
                        hdrs.get("nretry").cloned(),
                    ));
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
            (base, task)
        };

        let (h1_502, t1) = spawn_status_host("h1", "502 Bad Gateway", "bad gw", recorded.clone()).await;
        let (h2_503, t2) = spawn_status_host("h2", "503 Service Unavailable", "busy", recorded.clone()).await;
        let (h3_ok, t3) = spawn_status_host(
            "h3",
            "200 OK",
            r#"{"error_code":0,"data":{"msgId":"fo4_ok"}}"#,
            recorded.clone(),
        )
        .await;

        let enk = B64.encode([0x72u8; 32]);
        let client = ZaloApiClient::new("zalo.me", "imei-fo4".into(), "Linux".into()).unwrap();
        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        let hosts = vec![dead_base.clone(), h1_502.clone(), h2_503.clone(), h3_ok.clone()];
        ep.chat = dead_base.clone();
        ep.cloud = dead_base;
        ep.overrides.insert("chat".into(), hosts.clone());
        ep.overrides.insert("group_cloud_message".into(), hosts);
        client
            .set_session_credentials("222135".into(), "sek_fo4".into(), enk, Some(ep), None)
            .unwrap();

        let post_res = client
            .send_text("333444", false, "4-host post failover", 8001)
            .await
            .expect("POST must fail over across all 4 hosts (connect + 502 + 503 -> 200)");
        assert_eq!(post_res["data"]["msgId"].as_str(), Some("fo4_ok"));

        let get_res = client
            .get_cloud_mget(&["g9001".into()])
            .await
            .expect("GET must fail over across all 4 hosts (connect + 502 + 503 -> 200)");
        assert_eq!(get_res["data"]["msgId"].as_str(), Some("fo4_ok"));

        t1.abort();
        t2.abort();
        t3.abort();

        let logs = recorded.lock().unwrap().clone();
        let post_logs: Vec<_> = logs.iter().filter(|l| l.1 == "/api/message/sms").collect();
        assert_eq!(post_logs.len(), 3);
        assert_eq!(post_logs[0].0, "h1");
        assert_eq!(post_logs[0].2.as_deref(), Some("1"));
        assert_eq!(post_logs[1].0, "h2");
        assert_eq!(post_logs[1].2.as_deref(), Some("2"));
        assert_eq!(post_logs[2].0, "h3");
        assert_eq!(post_logs[2].2.as_deref(), Some("3"));

        let get_logs: Vec<_> = logs.iter().filter(|l| l.1 == "/api/cm/mget").collect();
        assert_eq!(get_logs.len(), 3);
        assert_eq!(get_logs[0].2.as_deref(), Some("1"));
        assert_eq!(get_logs[0].3.as_deref(), Some("1"));
        assert_eq!(get_logs[1].2.as_deref(), Some("2"));
        assert_eq!(get_logs[1].3.as_deref(), Some("2"));
        assert_eq!(get_logs[2].2.as_deref(), Some("3"));
        assert_eq!(get_logs[2].3.as_deref(), Some("3"));
    }

    #[tokio::test]
    async fn test_repro_get_server_info_refreshes_ws_and_service_map_and_cdn_omits_cookies_origin() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::endpoints::ServiceEndpoints;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let cdn_headers: Arc<Mutex<Option<HashMap<String, String>>>> = Arc::new(Mutex::new(None));
        let cdn_hdr_srv = cdn_headers.clone();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let Some((_method, path_q, hdrs, _body)) = read_full_http_request(&mut sock).await
                else {
                    continue;
                };
                let path = path_q.split('?').next().unwrap_or("");
                if path == "/cdn/avt.png" {
                    *cdn_hdr_srv.lock().unwrap() = Some(hdrs);
                    let png = b"\x89PNG\r\n\x1a\nCDN";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        png.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(png).await;
                    continue;
                }
                let body = serde_json::json!({
                    "error_code": 0,
                    "error_message": "Successful.",
                    "data": {
                        "server_time": 1_733_700_000_000i64,
                        "zpw_ws": ["wss://fresh-ws-1.zalo.me", "wss://fresh-ws-2.zalo.me"],
                        "zpw_service_map_v3": {
                            "chat": ["https://fresh-chat-1.zalo.me", "https://fresh-chat-2.zalo.me"]
                        }
                    }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = ZaloApiClient::new("zalo.me", "imei-srvinfo".into(), "Linux".into()).unwrap();
        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        ep.auth = base.clone();
        ep.ws_urls = vec!["wss://stale-dead-ws.zalo.me".into()];
        client
            .set_session_credentials(
                "222135".into(),
                "sek_secret_cookie".into(),
                B64.encode([0x73u8; 32]),
                Some(ep),
                None,
            )
            .unwrap();

        let _cfg = client.get_server_info().await.unwrap();
        let updated_ep = client.endpoints();
        assert_eq!(
            updated_ep.ws_urls,
            vec![
                "wss://fresh-ws-1.zalo.me".to_string(),
                "wss://fresh-ws-2.zalo.me".to_string()
            ],
            "get_server_info must refresh stale ws_urls"
        );
        assert_eq!(
            updated_ep.chat, "https://fresh-chat-1.zalo.me",
            "get_server_info must refresh zpw_service_map_v3 endpoints"
        );

        let bytes = client
            .download_bytes(&format!("{base}/cdn/avt.png"))
            .await
            .unwrap();
        assert_eq!(&bytes[..4], b"\x89PNG");
        srv.abort();

        let hdrs = cdn_headers.lock().unwrap().clone().unwrap();
        assert!(
            hdrs.get("cookie").is_none(),
            "CDN download_bytes must NOT leak API cookies: {hdrs:?}"
        );
        assert!(
            hdrs.get("origin").is_none(),
            "CDN download_bytes must NOT send Origin: https://chat.zalo.me: {hdrs:?}"
        );
        assert_eq!(
            client.current_ws_urls(),
            vec![
                "wss://fresh-ws-1.zalo.me".to_string(),
                "wss://fresh-ws-2.zalo.me".to_string()
            ]
        );
    }

    #[tokio::test]
    async fn test_group_visibility_send_helpers_and_e2ee_v2_and_transfer_sync_with_data() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        use serde_json::{json, Value};
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::constants::msg_type;
        use zalo_protocol::crypto::ZpwSekCipher;
        use zalo_protocol::models::QuoteRef;

        let enk = B64.encode([0x74u8; 32]);
        let cipher_srv = ZpwSekCipher::from_base64(&enk).unwrap();
        let recorded: Arc<Mutex<Vec<(String, String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_srv = recorded.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let Some((method, path_q, _hdrs, body)) = read_full_http_request(&mut sock).await
                else {
                    continue;
                };
                let (path, qs) = path_q.split_once('?').unwrap_or((&path_q, ""));
                let q = parse_kv_pairs(qs);
                let form = parse_kv_pairs(&body);
                let enc = form.get("params").or_else(|| q.get("params"));
                let dec = enc
                    .and_then(|ep| cipher_srv.decode_aes(ep).ok())
                    .and_then(|pt| serde_json::from_str::<Value>(&pt).ok())
                    .unwrap_or(Value::Null);
                rec_srv.lock().unwrap().push((method, path.to_string(), dec));
                let ok_body = r#"{"error_code":0,"data":{"msgId":"vis_ok"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    ok_body.len(),
                    ok_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = ZaloApiClient::new("zalo.me", "imei-vis".into(), "Linux".into()).unwrap();
        client
            .set_session_credentials(
                "222135".into(),
                "sek_v".into(),
                enk,
                Some(all_endpoints_to(&base)),
                None,
            )
            .unwrap();

        let q = QuoteRef {
            msg_id: "q1".into(),
            cli_msg_id: "cq1".into(),
            from_uid: "333444".into(),
            sender_name: "An".into(),
            preview: "Hi".into(),
            msg_type: msg_type::TEXT,
            ts_ms: 1733600000000,
        };
        client
            .send_text_with_options("g888001", true, "vis text", 1, 60_000, 2)
            .await
            .unwrap();
        client
            .send_quote_with_visibility("g888001", true, "vis quote", &q, 2, 2)
            .await
            .unwrap();
        client
            .send_mention_with_visibility("g888001", "@An hi", json!([]), 3, 2)
            .await
            .unwrap();
        client
            .send_link_with_visibility(
                "g888001",
                true,
                "https://rust-lang.org",
                "https://rust-lang.org",
                "Rust",
                "",
                "",
                4,
                2,
            )
            .await
            .unwrap();
        client
            .send_gif_with_visibility(
                "g888001",
                true,
                "https://cdn/g.gif",
                "https://cdn/t.jpg",
                100,
                100,
                "",
                5,
                2,
            )
            .await
            .unwrap();
        client
            .send_sticker_with_visibility("g888001", true, 10, 2, 3, 6, 2)
            .await
            .unwrap();
        client
            .send_e2ee_message_group_with_visibility("g888001", "GRP_CT", 7, 2)
            .await
            .unwrap();
        client
            .send_e2ee_message_1_1_v2(
                "333444",
                "E2EE_V2_CT",
                2,
                8,
                30_000,
                Some(&json!({"dev": 1})),
            )
            .await
            .unwrap();
        client
            .request_transfer_sync_with_data(9999, "sync_payload")
            .await
            .unwrap();
        srv.abort();

        let logs = recorded.lock().unwrap().clone();
        let find = |path: &str| {
            logs.iter()
                .find(|(_, p, _)| p == path)
                .unwrap_or_else(|| panic!("missing {path}"))
        };
        for path in [
            "/api/group/sendmsg",
            "/api/group/quote",
            "/api/group/mention",
            "/api/group/sendlink",
            "/api/group/gif",
            "/api/group/sticker",
            "/api/e2ee/pc/group/sms",
        ] {
            assert_eq!(
                find(path).2["visibility"].as_i64(),
                Some(2),
                "{path} must forward group visibility"
            );
        }
        assert_eq!(find("/api/group/sendmsg").2["ttl"].as_i64(), Some(60_000));
        assert_eq!(find("/api/group/mention").2["language"].as_str(), Some("vi"));

        let e2ee = &find("/api/e2ee/pc/message/sms").2;
        assert_eq!(e2ee["toId"], "333444");
        assert_eq!(e2ee["message"], "E2EE_V2_CT");
        assert_eq!(e2ee["platform"], 2);
        assert_eq!(e2ee["clientId"], 8);
        assert_eq!(e2ee["imei"], "imei-vis");
        assert_eq!(e2ee["ttl"], 30_000);
        assert_eq!(e2ee["e2eeExt"], r#"{"dev":1}"#);

        let tsync = find("/api/transfer-sync-v2/request-sync");
        assert_eq!(tsync.0, "GET");
        assert_eq!(tsync.2["reqId"], 9999);
        assert_eq!(tsync.2["data"], "sync_payload");
    }

    #[tokio::test]
    async fn test_ws_post_101_close_3002_backoff_max_retries_and_endpoint_stickiness() {
        use futures_util::SinkExt;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};
        use std::time::Instant;
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_async;
        use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
        use tokio_tungstenite::tungstenite::protocol::CloseFrame;
        use tokio_tungstenite::tungstenite::Message as WsMsg;

        let l0 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a0 = l0.local_addr().unwrap();
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();

        let ep0_accepts = Arc::new(AtomicUsize::new(0));
        let ep1_accepts = Arc::new(AtomicUsize::new(0));
        let ep0_times: Arc<Mutex<Vec<Instant>>> = Arc::new(Mutex::new(Vec::new()));

        let ep0_cnt = ep0_accepts.clone();
        let ep0_ts = ep0_times.clone();
        let srv0 = tokio::spawn(async move {
            while let Ok((stream, _)) = l0.accept().await {
                ep0_cnt.fetch_add(1, Ordering::SeqCst);
                ep0_ts.lock().unwrap().push(Instant::now());
                if let Ok(mut ws) = accept_async(stream).await {
                    let _ = ws
                        .send(WsMsg::Close(Some(CloseFrame {
                            code: CloseCode::Library(3002),
                            reason: "NOT_FOUND_WORKER".into(),
                        })))
                        .await;
                }
            }
        });

        let ep1_cnt = ep1_accepts.clone();
        let srv1 = tokio::spawn(async move {
            while let Ok((stream, _)) = l1.accept().await {
                ep1_cnt.fetch_add(1, Ordering::SeqCst);
                if let Ok(mut ws) = accept_async(stream).await {
                    let _ = ws
                        .send(WsMsg::Close(Some(CloseFrame {
                            code: CloseCode::Library(3002),
                            reason: "NOT_FOUND_WORKER".into(),
                        })))
                        .await;
                }
            }
        });

        let (handle, mut rx) = socket::spawn_socket_engine(
            socket::SocketConfig {
                ws_urls: vec![format!("ws://{a0}/ws"), format!("ws://{a1}/ws")],
                cookie_header: "zpw_sek=test".into(),
                domain: "zalo.me".into(),
                ping_interval_secs: 60,
                max_retries: Some(2),
            }
            .with_backoff_ms(vec![60, 220, 500])
            .with_rotate_after_failures(3),
        );

        let terminated = tokio::time::timeout(Duration::from_secs(3), async {
            while rx.recv().await.is_some() {}
        })
        .await;

        handle.shutdown();
        srv0.abort();
        srv1.abort();

        assert!(
            terminated.is_ok(),
            "post-101 close(3002) with max_retries=Some(2) must stop instead of looping forever"
        );
        assert_eq!(
            ep0_accepts.load(Ordering::SeqCst),
            3,
            "expected 3 total attempts (1 initial + 2 retries) on ep0 without rotating early"
        );
        assert_eq!(
            ep1_accepts.load(Ordering::SeqCst),
            0,
            "ep0 must remain sticky while consecutive failures < rotate_after_failures (3)"
        );

        let times = ep0_times.lock().unwrap().clone();
        assert_eq!(times.len(), 3);
        let gap1 = times[1].duration_since(times[0]);
        let gap2 = times[2].duration_since(times[1]);
        assert!(
            gap2 > gap1 && gap2 >= Duration::from_millis(160),
            "backoff must escalate across post-101 drops (gap1={gap1:?}, gap2={gap2:?})"
        );

        let r0 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ra0 = r0.local_addr().unwrap();
        let r1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ra1 = r1.local_addr().unwrap();
        let r0_cnt = Arc::new(AtomicUsize::new(0));
        let r1_cnt = Arc::new(AtomicUsize::new(0));
        let r0_c = r0_cnt.clone();
        let r0_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = r0.accept().await {
                r0_c.fetch_add(1, Ordering::SeqCst);
                if let Ok(mut ws) = accept_async(stream).await {
                    let _ = ws
                        .send(WsMsg::Close(Some(CloseFrame {
                            code: CloseCode::Library(3002),
                            reason: "NOT_FOUND_WORKER".into(),
                        })))
                        .await;
                }
            }
        });
        let r1_c = r1_cnt.clone();
        let r1_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = r1.accept().await {
                r1_c.fetch_add(1, Ordering::SeqCst);
                if let Ok(mut ws) = accept_async(stream).await {
                    let _ = ws
                        .send(WsMsg::Close(Some(CloseFrame {
                            code: CloseCode::Library(3002),
                            reason: "NOT_FOUND_WORKER".into(),
                        })))
                        .await;
                }
            }
        });
        let (h2, mut rx2) = socket::spawn_socket_engine(
            socket::SocketConfig {
                ws_urls: vec![format!("ws://{ra0}/ws"), format!("ws://{ra1}/ws")],
                cookie_header: "zpw_sek=test".into(),
                domain: "zalo.me".into(),
                ping_interval_secs: 60,
                max_retries: Some(3),
            }
            .with_backoff_ms(vec![20, 30, 40])
            .with_rotate_after_failures(3),
        );
        let done2 = tokio::time::timeout(Duration::from_secs(2), async {
            while rx2.recv().await.is_some() {}
        })
        .await;
        h2.shutdown();
        r0_srv.abort();
        r1_srv.abort();
        assert!(done2.is_ok());
        assert_eq!(r0_cnt.load(Ordering::SeqCst), 3);
        assert_eq!(
            r1_cnt.load(Ordering::SeqCst),
            1,
            "endpoint must rotate to ep1 on attempt 4 once rotate_after_failures=3 is reached"
        );
    }

    #[tokio::test]
    async fn test_ws_zlpws_post_101_raw_http_200_error_600_vs_transient_tcp() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_async;
        use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accepts = Arc::new(AtomicUsize::new(0));
            let acc_srv = accepts.clone();

            let srv = tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    acc_srv.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let ws_key = req
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                                Some(v.trim().to_string())
                            } else {
                                None
                            }
                        })
                        .unwrap_or_default();
                    let accept = derive_accept_key(ws_key.as_bytes());
                    let upgrade = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    let _ = sock.write_all(upgrade.as_bytes()).await;
                    let http200_err = concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Content-Type: application/json\r\n",
                        "Connection: Close\r\n",
                        "\r\n",
                        r#"{"error_code":600,"error_message":"zpw_sek not found or invalid","data":null}"#
                    );
                    let _ = sock.write_all(http200_err.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            });

            let (handle, mut rx) = socket::spawn_socket_engine(
                socket::SocketConfig {
                    ws_urls: vec![format!("ws://{addr}/ws")],
                    cookie_header: "zpw_sek=invalid".into(),
                    domain: "zalo.me".into(),
                    ping_interval_secs: 60,
                    max_retries: None,
                }
                .with_backoff_ms(vec![40, 80, 160]),
            );

            let mut events = Vec::new();
            let finished = tokio::time::timeout(Duration::from_secs(2), async {
                while let Some(ev) = rx.recv().await {
                    let is_expired = matches!(ev, RealtimeEvent::AuthExpired);
                    events.push(ev);
                    if is_expired {
                        break;
                    }
                }
            })
            .await;

            handle.shutdown();
            srv.abort();

            let saw_auth_expired = events
                .iter()
                .any(|e| matches!(e, RealtimeEvent::AuthExpired));
            let count = accepts.load(Ordering::SeqCst);
            assert!(
                finished.is_ok() && saw_auth_expired,
                "post-101 zlpws HTTP 200 error_code:600 must emit AuthExpired and stop; accepts={count}, events={events:?}"
            );
            assert!(
                count <= 3,
                "must not spin infinitely on post-101 zlpws rejection (accepts={count})"
            );
        }

        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accepts = Arc::new(AtomicUsize::new(0));
            let acc_srv = accepts.clone();

            let srv = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    acc_srv.fetch_add(1, Ordering::SeqCst);
                    if let Ok(ws) = accept_async(stream).await {
                        drop(ws);
                    }
                }
            });

            let (handle, mut rx) = socket::spawn_socket_engine(
                socket::SocketConfig {
                    ws_urls: vec![format!("ws://{addr}/ws")],
                    cookie_header: "zpw_sek=valid".into(),
                    domain: "zalo.me".into(),
                    ping_interval_secs: 60,
                    max_retries: Some(2),
                }
                .with_backoff_ms(vec![30, 60]),
            );

            let mut events = Vec::new();
            let finished = tokio::time::timeout(Duration::from_secs(2), async {
                while let Some(ev) = rx.recv().await {
                    events.push(ev);
                }
            })
            .await;

            handle.shutdown();
            srv.abort();

            assert!(finished.is_ok(), "transient TCP drops with max_retries=Some(2) must stop");
            assert!(
                !events.iter().any(|e| matches!(e, RealtimeEvent::AuthExpired)),
                "transient TCP drop must NEVER emit false AuthExpired: {events:?}"
            );
            assert_eq!(accepts.load(Ordering::SeqCst), 3);
        }
    }

    #[tokio::test]
    async fn test_ws_establish_timeout_fails_fast_and_rotates_immediately() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        use futures_util::SinkExt;
        use serde_json::json;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::Instant;
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_async;
        use tokio_tungstenite::tungstenite::Message as WsMsg;
        use zalo_protocol::constants::encrypt_type;

        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        let dead_accepts = Arc::new(AtomicUsize::new(0));
        let dead_cnt = dead_accepts.clone();
        let dead_srv = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = dead_listener.accept().await {
                dead_cnt.fetch_add(1, Ordering::SeqCst);
                held.push(sock);
            }
        });

        let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = ok_listener.local_addr().unwrap();
        let key = B64.encode([0x44u8; 32]);
        let ok_srv = tokio::spawn(async move {
            if let Ok((stream, _)) = ok_listener.accept().await {
                let mut ws = accept_async(stream).await.unwrap();
                let auth = WireFrame::encode_server_frame(
                    signal_cmd::AUTHEN,
                    1,
                    &json!({ "uid": "fast_failover_uid" }),
                    encrypt_type::AES_GCM_ZLIB,
                    Some(&key),
                    Some(&key),
                )
                .unwrap();
                let _ = ws.send(WsMsg::Binary(auth)).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });

        let t0 = Instant::now();
        let (handle, mut rx) = socket::spawn_socket_engine(
            socket::SocketConfig {
                ws_urls: vec![
                    format!("ws://{dead_addr}/ws"),
                    format!("ws://{ok_addr}/ws"),
                ],
                cookie_header: "zpw_sek=test".into(),
                domain: "zalo.me".into(),
                ping_interval_secs: 60,
                max_retries: Some(2),
            }
            .with_establish_timeout_ms(150)
            .with_backoff_ms(vec![30, 60])
            .with_rotate_after_failures(3),
        );

        let mut got_auth_uid = None;
        let res = tokio::time::timeout(Duration::from_secs(1), async {
            while let Some(ev) = rx.recv().await {
                if let RealtimeEvent::Authenticated { uid, .. } = ev {
                    got_auth_uid = Some(uid);
                    break;
                }
            }
        })
        .await;
        let elapsed = t0.elapsed();

        handle.shutdown();
        dead_srv.abort();
        ok_srv.abort();

        assert!(
            res.is_ok() && got_auth_uid.as_deref() == Some("fast_failover_uid"),
            "establish_timeout=150ms must fail dead endpoint within <1s and rotate immediately (elapsed={elapsed:?}, dead_accepts={})",
            dead_accepts.load(Ordering::SeqCst)
        );
        assert_eq!(
            dead_accepts.load(Ordering::SeqCst),
            1,
            "establish_timeout must rotate immediately on first timeout (not wait for rotate_after_failures=3)"
        );
    }

    #[tokio::test]
    async fn test_ws_authen_timeout_and_invalid_authen_rejected() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        use futures_util::SinkExt;
        use serde_json::json;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_async;
        use tokio_tungstenite::tungstenite::Message as WsMsg;
        use zalo_protocol::constants::encrypt_type;

        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accepts = Arc::new(AtomicUsize::new(0));
            let acc_srv = accepts.clone();
            let srv = tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((stream, _)) = listener.accept().await {
                    acc_srv.fetch_add(1, Ordering::SeqCst);
                    if let Ok(ws) = accept_async(stream).await {
                        held.push(ws);
                    }
                }
            });

            let (handle, mut rx) = socket::spawn_socket_engine(
                socket::SocketConfig {
                    ws_urls: vec![format!("ws://{addr}/ws")],
                    cookie_header: "zpw_sek=test".into(),
                    domain: "zalo.me".into(),
                    ping_interval_secs: 60,
                    max_retries: Some(1),
                }
                .with_authen_timeout_ms(150)
                .with_backoff_ms(vec![40, 120]),
            );

            let mut events = Vec::new();
            let res = tokio::time::timeout(Duration::from_secs(2), async {
                while let Some(ev) = rx.recv().await {
                    events.push(ev);
                }
            })
            .await;

            handle.shutdown();
            srv.abort();

            assert!(res.is_ok(), "authen_timeout must disconnect and terminate after max_retries=1");
            assert!(
                !events.iter().any(|e| matches!(e, RealtimeEvent::Authenticated { .. })),
                "Authenticated must never be emitted without AUTHEN frame"
            );
            assert_eq!(accepts.load(Ordering::SeqCst), 2, "expected 1 initial + 1 retry");
            assert!(
                events.iter().any(|e| matches!(e, RealtimeEvent::Disconnected { reason } if reason.contains("AUTHEN_TIMEOUT"))),
                "expected AUTHEN_TIMEOUT disconnect reason, got: {events:?}"
            );
        }

        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accepts = Arc::new(AtomicUsize::new(0));
            let acc_srv = accepts.clone();
            let key = B64.encode([0x66u8; 32]);
            let srv = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let n = acc_srv.fetch_add(1, Ordering::SeqCst) + 1;
                    let k = key.clone();
                    tokio::spawn(async move {
                        let mut ws = accept_async(stream).await.unwrap();
                        let frame = if n == 1 {
                            WireFrame::with_sub_cmd(
                                signal_cmd::AUTHEN,
                                1,
                                json!({ "error_code": 0, "data": { "uid": "bad_no_key" } }),
                            )
                            .encode()
                        } else {
                            WireFrame::encode_server_frame(
                                signal_cmd::AUTHEN,
                                1,
                                &json!({ "error_code": 102, "error_message": "invalid session" }),
                                encrypt_type::AES_GCM_ZLIB,
                                Some(&k),
                                Some(&k),
                            )
                            .unwrap()
                        };
                        let _ = ws.send(WsMsg::Binary(frame)).await;
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    });
                }
            });

            let (handle, mut rx) = socket::spawn_socket_engine(
                socket::SocketConfig {
                    ws_urls: vec![format!("ws://{addr}/ws")],
                    cookie_header: "zpw_sek=test".into(),
                    domain: "zalo.me".into(),
                    ping_interval_secs: 60,
                    max_retries: Some(1),
                }
                .with_authen_timeout_ms(400)
                .with_backoff_ms(vec![40, 120]),
            );

            let mut events = Vec::new();
            let res = tokio::time::timeout(Duration::from_secs(2), async {
                while let Some(ev) = rx.recv().await {
                    events.push(ev);
                }
            })
            .await;

            handle.shutdown();
            srv.abort();

            assert!(res.is_ok(), "invalid AUTHEN must not reset retry_count or hang");
            assert!(
                !events.iter().any(|e| matches!(e, RealtimeEvent::Authenticated { .. })),
                "invalid AUTHEN (missing key / error_code!=0) must NOT emit Authenticated: {events:?}"
            );
            assert_eq!(accepts.load(Ordering::SeqCst), 2, "expected 1 initial + 1 retry");
        }
    }

    #[tokio::test]
    async fn test_get_server_info_parses_socket_and_keepalive_timings_with_defaults_and_clamps() {
        use serde_json::json;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::endpoints::ServiceEndpoints;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_http = format!("http://{addr}");
        let req_idx = Arc::new(AtomicUsize::new(0));
        let idx_srv = req_idx.clone();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                if read_full_http_request(&mut sock).await.is_none() {
                    continue;
                }
                let n = idx_srv.fetch_add(1, Ordering::SeqCst);
                let body = match n {
                    0 => json!({
                        "error_code": 0,
                        "data": {
                            "server_time": 1733700000000i64,
                            "setttings": {
                                "features": {
                                    "socket": {
                                        "ping_interval": 180000,
                                        "establish_timeout": 15000,
                                        "timeout_authen": 15000
                                    }
                                },
                                "keepalive": {
                                    "keepalive_duration": 120
                                }
                            }
                        }
                    }),
                    1 => json!({
                        "error_code": 0,
                        "data": {
                            "server_time": 1733700000001i64
                        }
                    }),
                    _ => json!({
                        "error_code": 0,
                        "data": {
                            "server_time": 1733700000002i64,
                            "setttings": {
                                "features": {
                                    "socket": {
                                        "ping_interval": 5000,
                                        "establish_timeout": 500,
                                        "timeout_authen": 120000
                                    }
                                },
                                "keepalive": {
                                    "keepalive_duration": 10
                                }
                            }
                        }
                    }),
                }
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = ZaloApiClient::new("zalo.me", "imei-srvinfo".into(), "Linux".into()).unwrap();
        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        ep.auth = base_http;
        client.override_endpoints(ep);

        let cfg_live = client.get_server_info().await.unwrap();
        assert_eq!(cfg_live.socket_ping_interval_secs, 180);
        assert_eq!(cfg_live.keepalive_duration_secs, 120);
        assert_eq!(cfg_live.establish_timeout_ms, 15_000);
        assert_eq!(cfg_live.authen_timeout_ms, 15_000);

        let cfg_default = client.get_server_info().await.unwrap();
        assert_eq!(cfg_default.socket_ping_interval_secs, 60);
        assert_eq!(cfg_default.keepalive_duration_secs, 120);
        assert_eq!(cfg_default.establish_timeout_ms, 15_000);
        assert_eq!(cfg_default.authen_timeout_ms, 15_000);

        let cfg_clamped = client.get_server_info().await.unwrap();
        assert_eq!(cfg_clamped.socket_ping_interval_secs, 15);
        assert_eq!(cfg_clamped.keepalive_duration_secs, 30);
        assert_eq!(cfg_clamped.establish_timeout_ms, 3_000);
        assert_eq!(cfg_clamped.authen_timeout_ms, 60_000);

        srv.abort();
    }

    #[tokio::test]
    async fn test_ws_offline_queue_cursor_persists_across_reconnect_and_none_ids_queue_uses_int_one() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        use futures_util::{SinkExt, StreamExt};
        use serde_json::json;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_async;
        use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
        use tokio_tungstenite::tungstenite::protocol::CloseFrame;
        use tokio_tungstenite::tungstenite::Message as WsMsg;
        use zalo_protocol::constants::encrypt_type;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let key = B64.encode([0x59u8; 32]);
        let conn_num = Arc::new(AtomicUsize::new(0));
        let recorded: Arc<Mutex<Vec<(usize, WireFrame)>>> = Arc::new(Mutex::new(Vec::new()));

        let conn_srv = conn_num.clone();
        let rec_srv = recorded.clone();
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let n = conn_srv.fetch_add(1, Ordering::SeqCst) + 1;
                let mut ws = accept_async(stream).await.unwrap();
                let auth = WireFrame::encode_server_frame(
                    signal_cmd::AUTHEN,
                    1,
                    &json!({
                        "error_code": 0,
                        "data": {
                            "uid": "cursor_uid",
                            "qCmds": [
                                { "cmd": 510, "subCmd": 1 },
                                { "cmd": 518, "subCmd": 0 },
                                { "cmd": 519, "subCmd": 0 }
                            ]
                        }
                    }),
                    encrypt_type::AES_GCM_ZLIB,
                    Some(&key),
                    Some(&key),
                )
                .unwrap();
                let _ = ws.send(WsMsg::Binary(auth)).await;

                let mut seen_this_conn = 0usize;
                while let Some(Ok(WsMsg::Binary(bytes))) = ws.next().await {
                    if let Ok(frame) = WireFrame::decode_raw(&bytes) {
                        rec_srv.lock().unwrap().push((n, frame.clone()));
                        seen_this_conn += 1;
                        if n == 1 && frame.cmd as i32 == signal_cmd::PULL_MSG_1_1 {
                            let resp = WireFrame::encode_server_frame(
                                signal_cmd::PULL_MSG_1_1,
                                1,
                                &json!({
                                    "error_code": 0,
                                    "data": {
                                        "lastActionId": "987654",
                                        "more": false,
                                        "msgs": []
                                    }
                                }),
                                encrypt_type::AES_GCM_ZLIB,
                                Some(&key),
                                None,
                            )
                            .unwrap();
                            let _ = ws.send(WsMsg::Binary(resp)).await;
                        }
                        if n == 1 && seen_this_conn >= 3 {
                            tokio::time::sleep(Duration::from_millis(60)).await;
                            let _ = ws
                                .send(WsMsg::Close(Some(CloseFrame {
                                    code: CloseCode::Library(3002),
                                    reason: "RECONNECT".into(),
                                })))
                                .await;
                            break;
                        }
                        if n >= 2 && seen_this_conn >= 3 {
                            break;
                        }
                    }
                }
            }
        });

        let (handle, mut rx) = socket::spawn_socket_engine(
            socket::SocketConfig {
                ws_urls: vec![format!("ws://{addr}/ws")],
                cookie_header: "zpw_sek=cursor".into(),
                domain: "zalo.me".into(),
                ping_interval_secs: 60,
                max_retries: Some(2),
            }
            .with_backoff_ms(vec![40, 80]),
        );

        let mut auths = 0usize;
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(ev) = rx.recv().await {
                if matches!(ev, RealtimeEvent::Authenticated { .. }) {
                    auths += 1;
                    if auths >= 2 {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        break;
                    }
                }
            }
        })
        .await;

        handle.shutdown();
        srv.abort();

        assert_eq!(auths, 2, "expected 2 authenticated sessions across reconnect");
        let frames = recorded.lock().unwrap().clone();
        let find_pull = |conn: usize, cmd: i32| {
            frames
                .iter()
                .find(|(c, f)| *c == conn && f.cmd as i32 == cmd)
                .map(|(_, f)| f.clone())
                .unwrap_or_else(|| panic!("missing cmd={cmd} pull on conn={conn}; frames={frames:?}"))
        };

        let p510_1 = find_pull(1, signal_cmd::PULL_MSG_1_1);
        assert_eq!(p510_1.data["lastId"], json!("1"));

        let p518_1 = find_pull(1, signal_cmd::OFFLINE_ACK_ONE_ONE);
        assert_eq!(
            p518_1.data["lastId"],
            json!(1),
            "cmd 518 (none_ids_queue) must send integer 1 for lastId, got: {}",
            p518_1.data["lastId"]
        );
        let p519_1 = find_pull(1, signal_cmd::OFFLINE_ACK_GROUP);
        assert_eq!(
            p519_1.data["lastId"],
            json!(1),
            "cmd 519 (none_ids_queue) must send integer 1 for lastId, got: {}",
            p519_1.data["lastId"]
        );

        let p510_2 = find_pull(2, signal_cmd::PULL_MSG_1_1);
        assert_eq!(
            p510_2.data["lastId"],
            json!("987654"),
            "cmd 510 pull on reconnect must resume persisted cursor instead of resetting to \"1\""
        );
        let p518_2 = find_pull(2, signal_cmd::OFFLINE_ACK_ONE_ONE);
        assert_eq!(p518_2.data["lastId"], json!(1));
        let p519_2 = find_pull(2, signal_cmd::OFFLINE_ACK_GROUP);
        assert_eq!(p519_2.data["lastId"], json!(1));
    }

    #[tokio::test]
    async fn test_repro_unit2_wrong_domain_404_routes_and_logout_v2() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        use serde_json::{json, Value};
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::crypto::ZpwSekCipher;
        use zalo_protocol::endpoints::ServiceEndpoints;
        use zalo_protocol::models::Language;

        let enk = B64.encode([0x77u8; 32]);
        let cipher_srv = ZpwSekCipher::from_base64(&enk).unwrap();

        #[derive(Debug, Clone)]
        struct DomainHit {
            domain: &'static str,
            method: String,
            path: String,
            params: Value,
            query: HashMap<String, String>,
        }
        let recorded: Arc<Mutex<Vec<DomainHit>>> = Arc::new(Mutex::new(Vec::new()));

        let spawn_strict_domain = |label: &'static str,
                                   allowed_paths: &'static [&'static str],
                                   rec: Arc<Mutex<Vec<DomainHit>>>,
                                   cipher: ZpwSekCipher| async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let task = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let Some((method, path_q, _headers, body)) =
                        read_full_http_request(&mut sock).await
                    else {
                        continue;
                    };
                    let (path, qs) = path_q.split_once('?').unwrap_or((&path_q, ""));
                    let q = parse_kv_pairs(qs);
                    let form = parse_kv_pairs(&body);
                    let enc_param = form.get("params").or_else(|| q.get("params"));
                    let dec = enc_param
                        .and_then(|ep| cipher.decode_aes(ep).ok())
                        .and_then(|pt| serde_json::from_str::<Value>(&pt).ok())
                        .unwrap_or(Value::Null);
                    rec.lock().unwrap().push(DomainHit {
                        domain: label,
                        method,
                        path: path.to_string(),
                        params: dec,
                        query: q,
                    });

                    if !allowed_paths.contains(&path) {
                        let not_found = r#"{"error_code":404,"error_message":"Not Found"}"#;
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            not_found.len(),
                            not_found
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        continue;
                    }

                    let resp_body = if path == "/api/login/logOut" {
                        json!({ "error_code": 0, "error_message": "Logged out" }).to_string()
                    } else {
                        let inner = json!({ "error_code": 0, "data": { "domain": label, "path": path } });
                        let ct = cipher.encode_aes(&inner.to_string()).unwrap();
                        json!({ "error_code": 0, "data": ct }).to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
            (base, task)
        };

        let (chat_base, t_chat) =
            spawn_strict_domain("chat", &[], recorded.clone(), cipher_srv.clone()).await;
        let (group_base, t_group) =
            spawn_strict_domain("group", &[], recorded.clone(), cipher_srv.clone()).await;
        let (file_base, t_file) = spawn_strict_domain(
            "file",
            &[
                "/api/message/forward",
                "/api/group/forward",
                "/api/message/mforward",
                "/api/group/mforward",
                "/api/message/parselink",
            ],
            recorded.clone(),
            cipher_srv.clone(),
        )
        .await;
        let (sticker_base, t_sticker) = spawn_strict_domain(
            "sticker",
            &["/api/message/giphy/search"],
            recorded.clone(),
            cipher_srv.clone(),
        )
        .await;
        let (profile_base, t_profile) = spawn_strict_domain(
            "profile",
            &["/api/social/profile/lastOnline"],
            recorded.clone(),
            cipher_srv.clone(),
        )
        .await;
        let (cloud_base, t_cloud) = spawn_strict_domain(
            "cloud",
            &["/api/cm/getoldv2"],
            recorded.clone(),
            cipher_srv.clone(),
        )
        .await;
        let (auth_base, t_auth) = spawn_strict_domain(
            "auth",
            &["/api/login/logOut"],
            recorded.clone(),
            cipher_srv,
        )
        .await;

        let client = ZaloApiClient::new("zalo.me", "imei-unit2".into(), "LinuxPC".into()).unwrap();
        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        ep.chat = chat_base;
        ep.group = group_base;
        ep.file = file_base;
        ep.sticker = sticker_base;
        ep.profile = profile_base;
        ep.cloud = cloud_base;
        ep.auth = auth_base;
        client
            .set_session_credentials("222135".into(), "sek_unit2".into(), enk, Some(ep), None)
            .unwrap();

        client
            .forward_message(&["333444".into()], false, json!({ "message": "hi" }), 1, 1001)
            .await
            .expect("1:1 forward must hit ServiceDomain::File");
        client
            .forward_message(&["g888001".into()], true, json!({ "message": "hi" }), 1, 1002)
            .await
            .expect("group forward must hit ServiceDomain::File");
        client
            .forward_message(
                &["333444".into(), "555666".into()],
                false,
                json!({ "message": "multi" }),
                1,
                1003,
            )
            .await
            .expect("1:1 mforward must hit ServiceDomain::File");
        client
            .forward_message(
                &["g888001".into(), "g888002".into()],
                true,
                json!({ "message": "multi" }),
                1,
                1004,
            )
            .await
            .expect("group mforward must hit ServiceDomain::File");
        client
            .parse_link("https://example.com")
            .await
            .expect("parse_link must hit ServiceDomain::File");
        client
            .search_gifs("hello", 0, 10)
            .await
            .expect("search_gifs must hit ServiceDomain::Sticker");
        client
            .get_last_online("333444", 0)
            .await
            .expect("get_last_online must hit ServiceDomain::Profile");
        client
            .get_group_history("g888001", 25)
            .await
            .expect("get_group_history must hit ServiceDomain::Cloud /api/cm/getoldv2");
        client
            .logout_v2(Language::Vietnamese, Some("comp_1"))
            .await
            .expect("logout_v2 must hit active /api/login/logOut without 404");

        assert!(client.uid().is_none(), "logout_v2 must clear uid");
        assert!(
            client.cookie_header_for_ws().is_empty(),
            "logout_v2 must clear cookies"
        );

        for t in [t_chat, t_group, t_file, t_sticker, t_profile, t_cloud, t_auth] {
            t.abort();
        }

        let hits = recorded.lock().unwrap().clone();
        let assert_hit = |path: &str, domain: &str, expected_method: &str| {
            let h = hits
                .iter()
                .find(|r| r.path == path)
                .unwrap_or_else(|| panic!("missing hit for {path}; hits={hits:?}"));
            assert_eq!(h.domain, domain, "{path} hit wrong domain");
            assert_eq!(h.method, expected_method, "{path} used wrong HTTP method");
            h.clone()
        };
        let fwd1 = assert_hit("/api/message/forward", "file", "POST");
        assert_eq!(fwd1.params["toId"].as_str(), Some("333444"));
        let fwdg = assert_hit("/api/group/forward", "file", "POST");
        assert_eq!(fwdg.params["grid"].as_str(), Some("888001"));
        assert_hit("/api/message/mforward", "file", "POST");
        assert_hit("/api/group/mforward", "file", "POST");
        let pl = assert_hit("/api/message/parselink", "file", "GET");
        assert_eq!(pl.params["link"].as_str(), Some("https://example.com"));
        let gif = assert_hit("/api/message/giphy/search", "sticker", "GET");
        assert_eq!(gif.params["keyword"].as_str(), Some("hello"));
        let last_onl = assert_hit("/api/social/profile/lastOnline", "profile", "GET");
        assert_eq!(last_onl.params["uid"].as_str(), Some("333444"));
        assert_eq!(last_onl.params["conv_type"].as_i64(), Some(0));
        assert_eq!(last_onl.params["imei"].as_str(), Some("imei-unit2"));
        let gh = assert_hit("/api/cm/getoldv2", "cloud", "GET");
        assert_eq!(gh.params["groupId"].as_str(), Some("888001"));
        let lo = assert_hit("/api/login/logOut", "auth", "GET");
        assert_eq!(lo.query.get("imei").map(String::as_str), Some("imei-unit2"));
        assert!(
            !hits.iter().any(|r| r.path == "/api/v2/login/logOut"),
            "logout_v2 must not waste a 404 roundtrip on retired /api/v2/login/logOut"
        );
        assert!(
            !hits.iter().any(|r| r.path == "/api/group/history"),
            "get_group_history must not hit retired /api/group/history"
        );
    }

    #[tokio::test]
    async fn test_repro_unit2_transfer_sync_v2_ws_590_592_payloads_and_closed_channel_err() {
        use futures_util::{SinkExt, StreamExt};
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::Message as WsMsg;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (frames_tx, frames_rx) =
            tokio::sync::oneshot::channel::<Vec<(i32, u8, serde_json::Value)>>();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let auth_frame = WireFrame::with_sub_cmd(
                signal_cmd::AUTHEN,
                1,
                serde_json::json!({
                    "error_code": 0,
                    "key": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0x23u8; 32]),
                    "data": { "uid": "u_sync_v2" }
                }),
            );
            ws.send(WsMsg::Binary(auth_frame.encode())).await.unwrap();

            let mut received = Vec::new();
            let deadline = tokio::time::sleep(Duration::from_secs(3));
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    msg = ws.next() => match msg {
                        Some(Ok(WsMsg::Binary(b))) if b.len() >= 4 => {
                            let raw = WireFrame::decode_raw(&b).unwrap();
                            received.push((raw.cmd as i32, raw.sub_cmd, raw.data));
                            if received.len() >= 2 {
                                break;
                            }
                        }
                        Some(Ok(WsMsg::Close(_))) | None => break,
                        _ => {}
                    }
                }
            }
            let _ = frames_tx.send(received);
        });

        let (handle, mut rx) = socket::spawn_socket_engine(socket::SocketConfig {
            ws_urls: vec![format!("ws://{addr}/ws")],
            cookie_header: "zpw_sek=syncv2".into(),
            domain: "zalo.me".into(),
            ping_interval_secs: 60,
            max_retries: Some(0),
        });

        let mut authed = false;
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(ev) = rx.recv().await {
                if matches!(ev, RealtimeEvent::Authenticated { .. }) {
                    authed = true;
                    handle.request_mobile_sync().unwrap();
                    break;
                }
            }
        })
        .await;
        assert!(authed, "expected loopback AUTHEN");

        let frames = tokio::time::timeout(Duration::from_secs(3), frames_rx)
            .await
            .expect("timed out waiting for Transfer Sync v2 frames")
            .unwrap();
        assert_eq!(frames.len(), 2);

        let (cmd0, sub0, body0) = &frames[0];
        assert_eq!(*cmd0, signal_cmd::SYNC_MESSAGE_REQUEST);
        assert_eq!(*sub0, 0);
        let req_id_0 = body0["reqId"]
            .as_u64()
            .expect("cmd 590 must include positive numeric reqId");
        assert!(req_id_0 > 0);
        let d0 = &body0["data"];
        let sync_id_0 = d0["syncId"]
            .as_str()
            .filter(|s| !s.is_empty())
            .expect("cmd 590 data must include non-empty syncId");
        assert_eq!(d0["ver"].as_i64(), Some(1), "cmd 590 data.ver must be 1");
        assert!(d0["syncType"].as_i64().is_some(), "cmd 590 data.syncType missing");
        assert_eq!(d0["toDevice"].as_i64(), Some(0), "cmd 590 data.toDevice must be 0 (Mobile)");
        assert!(
            d0["deviceName"].as_str().is_some_and(|s| !s.trim().is_empty()),
            "cmd 590 data.deviceName must be non-empty"
        );
        let req_obj = d0["req"].as_object().expect("cmd 590 data.req must be an object");
        assert!(req_obj.contains_key("type"), "cmd 590 data.req.type missing");
        assert!(req_obj.contains_key("queries"), "cmd 590 data.req.queries missing");

        let (cmd1, sub1, body1) = &frames[1];
        assert_eq!(*cmd1, signal_cmd::SYNC_MESSAGE_REQUEST_MOBILE_WAKE_UP);
        assert_eq!(*sub1, 0);
        let req_id_1 = body1["reqId"]
            .as_u64()
            .expect("cmd 592 must include positive numeric reqId");
        assert!(req_id_1 > 0 && req_id_1 != req_id_0);
        assert_eq!(
            body1["syncId"].as_str(),
            Some(sync_id_0),
            "cmd 592 syncId must match cmd 590 syncId"
        );
        assert_eq!(
            body1["toDevice"].as_i64(),
            Some(0),
            "cmd 592 toDevice must be 0 (Mobile)"
        );

        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(1), server).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            handle.request_mobile_sync().is_err(),
            "request_mobile_sync must return Err when WS channel is closed"
        );
    }

    #[test]
    fn test_parse_push_message_photo_group_metadata_and_hd_url_priority() {
        use serde_json::json;

        let msg_str = socket::parse_push_message(
            &json!({
                "msgId": "pg_str_1",
                "cliMsgId": "1796784577002",
                "uidFrom": "333444",
                "idTo": "222135",
                "msgType": "chat.photo",
                "content": {
                    "href": "https://cdn/normal.jpg",
                    "thumb": "https://cdn/thumb.jpg",
                    "params": "{\"is_group_layout\":1,\"group_layout_id\":\"1796784577000\",\"total_item_in_group\":4,\"id_in_group\":2,\"hd\":\"https://cdn/hd.jpg\",\"width\":1536,\"height\":2048}"
                },
                "ts": 1796784577002i64
            }),
            false,
            Some("222135"),
            Some("222135"),
        )
        .unwrap();
        let att_str = msg_str.attachment.expect("photo attachment");
        assert_eq!(att_str.group_layout_id.as_deref(), Some("1796784577000"));
        assert_eq!(att_str.id_in_group, Some(2));
        assert_eq!(att_str.total_item_in_group, Some(4));
        assert_eq!(att_str.url.as_deref(), Some("https://cdn/hd.jpg"));
        assert_eq!(att_str.thumb_url.as_deref(), Some("https://cdn/thumb.jpg"));
        assert_eq!(att_str.width, Some(1536));
        assert_eq!(att_str.height, Some(2048));

        let msg_num = socket::parse_push_message(
            &json!({
                "msgId": "pg_num_1",
                "cliMsgId": "1796784577003",
                "uidFrom": "333444",
                "idTo": "222135",
                "msgType": "chat.photo",
                "content": {
                    "href": "https://cdn/normal_only.jpg",
                    "params": {
                        "is_group_layout": 1,
                        "group_layout_id": 1796784577000i64,
                        "total_item_in_group": 4,
                        "id_in_group": 3,
                        "hd": "https://cdn/hd_num.jpg",
                        "width": 1536,
                        "height": 2048
                    }
                },
                "ts": 1796784577003i64
            }),
            false,
            Some("222135"),
            Some("222135"),
        )
        .unwrap();
        let att_num = msg_num.attachment.expect("photo attachment");
        assert_eq!(att_num.group_layout_id.as_deref(), Some("1796784577000"));
        assert_eq!(att_num.id_in_group, Some(3));
        assert_eq!(att_num.total_item_in_group, Some(4));
        assert_eq!(att_num.url.as_deref(), Some("https://cdn/hd_num.jpg"));
        assert_eq!(att_num.thumb_url.as_deref(), Some("https://cdn/normal_only.jpg"));

        let msg_camel = socket::parse_push_message(
            &json!({
                "msgId": "pg_camel_1",
                "cliMsgId": "1796784577004",
                "uidFrom": "333444",
                "idTo": "222135",
                "msgType": "chat.photo",
                "content": {
                    "href": "https://cdn/camel_normal.jpg",
                    "thumbUrl": "https://cdn/camel_thumb.jpg",
                    "hdUrl": "https://cdn/camel_hd.jpg",
                    "params": "{\"isGroupLayout\":1,\"groupLayoutId\":1796784577999,\"totalItemInGroup\":5,\"idInGroup\":1}"
                },
                "ts": 1796784577004i64
            }),
            false,
            Some("222135"),
            Some("222135"),
        )
        .unwrap();
        let att_camel = msg_camel.attachment.expect("camelCase photo attachment");
        assert_eq!(att_camel.group_layout_id.as_deref(), Some("1796784577999"));
        assert_eq!(att_camel.id_in_group, Some(1));
        assert_eq!(att_camel.total_item_in_group, Some(5));
        assert_eq!(att_camel.url.as_deref(), Some("https://cdn/camel_hd.jpg"));
        assert_eq!(att_camel.thumb_url.as_deref(), Some("https://cdn/camel_thumb.jpg"));

        let msg_single = socket::parse_push_message(
            &json!({
                "msgId": "pg_single_1",
                "uidFrom": "333444",
                "idTo": "222135",
                "msgType": "chat.photo",
                "content": {
                    "href": "https://cdn/single.jpg",
                    "params": "{\"is_group_layout\":0,\"group_layout_id\":0,\"total_item_in_group\":0,\"id_in_group\":0}"
                },
                "ts": 1796784577005i64
            }),
            false,
            Some("222135"),
            Some("222135"),
        )
        .unwrap();
        let att_single = msg_single.attachment.expect("single photo attachment");
        assert_eq!(att_single.group_layout_id, None);
        assert_eq!(att_single.id_in_group, None);
        assert_eq!(att_single.total_item_in_group, None);
    }

    #[tokio::test]
    async fn test_send_photo_multipart_with_bundle_merges_group_layout_params() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        use serde_json::Value;
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use zalo_protocol::crypto::ZpwSekCipher;
        use zalo_protocol::endpoints::ServiceEndpoints;
        use zalo_protocol::models::PhotoBundleMeta;

        let enk = B64.encode([0x42u8; 32]);
        let cipher_srv = ZpwSekCipher::from_base64(&enk).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_base = format!("http://{}", listener.local_addr().unwrap());
        let recorded: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_srv = recorded.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let Some((_method, path_q, _hdrs, _body)) = read_full_http_request(&mut sock).await
                else {
                    continue;
                };
                let (path, qs) = path_q.split_once('?').unwrap_or((&path_q, ""));
                let q = parse_kv_pairs(qs);
                let dec = q
                    .get("params")
                    .and_then(|ep| cipher_srv.decode_aes(ep).ok())
                    .and_then(|pt| serde_json::from_str::<Value>(&pt).ok())
                    .unwrap_or(Value::Null);
                rec_srv.lock().unwrap().push((path.to_string(), dec));

                let ok_body = r#"{"error_code":0,"error_message":"Successful.","data":{"msgId":"777"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    ok_body.len(),
                    ok_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = ZaloApiClient::new("zalo.me", "imei-bundle-test".into(), "Linux".into()).unwrap();
        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        ep.file = api_base;
        client
            .set_session_credentials("222135".into(), "sek_b".into(), enk, Some(ep), None)
            .unwrap();

        for idx in 0..3u32 {
            let bundle = PhotoBundleMeta {
                group_layout_id: "1796784599000".into(),
                id_in_group: idx,
                total_item_in_group: 3,
            };
            client
                .send_photo_multipart_with_bundle(
                    "333444",
                    false,
                    &format!("p_{idx}.jpg"),
                    b"JPEG".to_vec(),
                    800,
                    600,
                    "",
                    6000 + idx as i64,
                    Some(&bundle),
                )
                .await
                .unwrap();
        }
        let single_bundle = PhotoBundleMeta {
            group_layout_id: "1796784599001".into(),
            id_in_group: 0,
            total_item_in_group: 1,
        };
        client
            .send_photo_multipart_with_bundle(
                "g888001",
                true,
                "solo.jpg",
                b"JPEG".to_vec(),
                640,
                480,
                "",
                6010,
                Some(&single_bundle),
            )
            .await
            .unwrap();

        srv.abort();

        let reqs = recorded.lock().unwrap().clone();
        assert_eq!(reqs.len(), 4);
        for (idx, (path, params)) in reqs.iter().enumerate().take(3) {
            assert_eq!(path, "/api/message/photo");
            assert_eq!(params["isGroupLayout"], 1, "bundle photo {idx} must set isGroupLayout=1");
            assert_eq!(params["groupLayoutId"], "1796784599000");
            assert_eq!(params["totalItemInGroup"], 3);
            assert_eq!(params["idInGroup"], idx as u64);
        }
        let (solo_path, solo_params) = &reqs[3];
        assert_eq!(solo_path, "/api/group/sendpt");
        assert!(solo_params.get("isGroupLayout").is_none());
        assert!(solo_params.get("groupLayoutId").is_none());
    }
}
