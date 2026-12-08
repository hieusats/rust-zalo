pub mod client;
pub mod loopback;
pub mod socket;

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
}
