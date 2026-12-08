//! High-performance realtime WebSocket engine matching Zalo's `WebsocketManager` (`sync-v2-sub-worker`).
//! Features:
//! - Multi-endpoint rotation (`zpw_ws`) with Fibonacci/exponential backoff + jitter
//! - Binary 4-byte LE header framing (`[ver, cmd_lo, cmd_hi, subCmd]`)
//! - `AUTHEN` (cmd 1) `cipherKey` capture + AES-GCM-16B-IV/AAD + zlib inflate
//! - Periodic `PING` (cmd 2) heartbeat with live RTT telemetry
//! - Outbound send queue while disconnected + automatic flush after auth

use anyhow::{Context, Result};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tracing::{debug, info, warn};

use zalo_protocol::constants::{client_type, msg_type, signal_cmd, socket_sub_cmd};
use zalo_protocol::frame::WireFrame;
use zalo_protocol::models::{Message, Reaction, RealtimeEvent};

#[derive(Debug, Clone)]
pub struct SocketConfig {
    pub ws_urls: Vec<String>,
    pub cookie_header: String,
    pub domain: String,
    pub ping_interval_secs: u64,
    pub max_retries: Option<usize>,
}

pub struct SocketHandle {
    outbound_tx: mpsc::UnboundedSender<WireFrame>,
    shutdown_tx: mpsc::UnboundedSender<()>,
}

impl SocketHandle {
    pub fn send_frame(&self, frame: WireFrame) -> Result<()> {
        self.outbound_tx
            .send(frame)
            .map_err(|_| anyhow::anyhow!("socket engine closed"))
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(());
    }
}

/// Spawn the asynchronous WebSocket loop onto the current Tokio runtime.
pub fn spawn_socket_engine(
    config: SocketConfig,
) -> (SocketHandle, mpsc::UnboundedReceiver<RealtimeEvent>) {
    let rt = tokio::runtime::Handle::current();
    spawn_socket_engine_on(&rt, config)
}

/// Spawn the asynchronous WebSocket loop onto an explicit Tokio runtime handle
/// (safe to call from non-Tokio GUI main threads such as CPUI / winit).
pub fn spawn_socket_engine_on(
    rt: &tokio::runtime::Handle,
    config: SocketConfig,
) -> (SocketHandle, mpsc::UnboundedReceiver<RealtimeEvent>) {
    let (event_tx, event_rx) = mpsc::unbounded_channel();
    let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<WireFrame>();
    let (shutdown_tx, mut shutdown_rx) = mpsc::unbounded_channel::<()>();

    rt.spawn(async move {
        let mut endpoint_idx = 0usize;
        let mut retry_count = 0usize;
        let mut pending_outbound: Vec<WireFrame> = Vec::new();
        const BACKOFF_MS: [u64; 5] = [1000, 3000, 8000, 15000, 30000];

        loop {
            if shutdown_rx.try_recv().is_ok() {
                break;
            }
            if config.ws_urls.is_empty() {
                let _ = event_tx.send(RealtimeEvent::Disconnected {
                    reason: "No zpw_ws endpoints configured".into(),
                });
                break;
            }

            let raw_ep = &config.ws_urls[endpoint_idx % config.ws_urls.len()];
            let sep = if raw_ep.contains('?') { '&' } else { '?' };
            let now_ms = Utc::now().timestamp_millis();
            let full_url = format!(
                "{raw_ep}{sep}zpw_ver={}&zpw_type={}&t={now_ms}",
                client_type::CLIENT_VERSION,
                client_type::API_TYPE_DESKTOP
            );

            debug!("Connecting Zalo WebSocket: {full_url}");
            let req = match build_ws_request(&full_url, &config.domain, &config.cookie_header) {
                Ok(r) => r,
                Err(e) => {
                    warn!("Invalid WebSocket request: {e}");
                    break;
                }
            };

            match tokio_tungstenite::connect_async(req).await {
                Ok((mut ws, _)) => {
                    info!("Zalo WebSocket connected to {raw_ep}");
                    retry_count = 0;
                    let _ = event_tx.send(RealtimeEvent::Connected {
                        endpoint: raw_ep.clone(),
                    });

                    let mut cipher_key: Option<String> = None;
                    let mut authenticated = false;
                    let mut last_ping_sent: Option<(i64, Instant)> = None;
                    let mut ping_interval =
                        tokio::time::interval(Duration::from_secs(config.ping_interval_secs.max(5)));
                    ping_interval.tick().await; // consume initial tick

                    loop {
                        tokio::select! {
                            _ = shutdown_rx.recv() => {
                                let _ = ws.close(None).await;
                                return;
                            }
                            _ = ping_interval.tick() => {
                                if authenticated {
                                    let event_id = Utc::now().timestamp_millis();
                                    let ping = WireFrame::with_sub_cmd(
                                        signal_cmd::PING,
                                        socket_sub_cmd::KEEP_CONNECTION,
                                        json!({ "eventId": event_id }),
                                    );
                                    if ws.send(WsMsg::Binary(ping.encode().into())).await.is_ok() {
                                        last_ping_sent = Some((event_id, Instant::now()));
                                    } else {
                                        break;
                                    }
                                }
                            }
                            Some(frame) = outbound_rx.recv() => {
                                if authenticated {
                                    if ws.send(WsMsg::Binary(frame.encode().into())).await.is_err() {
                                        pending_outbound.push(frame);
                                        break;
                                    }
                                } else {
                                    pending_outbound.push(frame);
                                }
                            }
                            inbound = ws.next() => {
                                match inbound {
                                    Some(Ok(WsMsg::Binary(bytes))) => {
                                        match WireFrame::decode_server_frame(&bytes, cipher_key.as_deref()) {
                                            Ok((frame, new_key)) => {
                                                if let Some(k) = new_key {
                                                    cipher_key = Some(k);
                                                }
                                                let cmd = frame.cmd as i32;
                                                if cmd == signal_cmd::AUTHEN {
                                                    authenticated = true;
                                                    let uid = frame.data["uid"].as_str().unwrap_or_default().to_string();
                                                    let _ = event_tx.send(RealtimeEvent::Authenticated {
                                                        uid,
                                                        cipher_key_present: cipher_key.is_some(),
                                                    });
                                                    // Flush queued outbound frames
                                                    for pf in pending_outbound.drain(..) {
                                                        let _ = ws.send(WsMsg::Binary(pf.encode().into())).await;
                                                    }
                                                } else if cmd == signal_cmd::PING {
                                                    if let Some((_, t0)) = last_ping_sent.take() {
                                                        let _ = event_tx.send(RealtimeEvent::Pong {
                                                            rtt_ms: t0.elapsed().as_secs_f64() * 1000.0,
                                                        });
                                                    }
                                                } else {
                                                    dispatch_decoded_frame(&frame, &event_tx);
                                                }
                                            }
                                            Err(e) => {
                                                warn!("Failed decoding WS frame: {e}");
                                            }
                                        }
                                    }
                                    Some(Ok(WsMsg::Ping(p))) => {
                                        let _ = ws.send(WsMsg::Pong(p)).await;
                                    }
                                    Some(Ok(WsMsg::Close(c))) => {
                                        let reason = c.map(|f| format!("code={} {}", f.code, f.reason)).unwrap_or_else(|| "closed".into());
                                        let _ = event_tx.send(RealtimeEvent::Disconnected { reason });
                                        break;
                                    }
                                    Some(Err(e)) => {
                                        let _ = event_tx.send(RealtimeEvent::Disconnected { reason: e.to_string() });
                                        break;
                                    }
                                    None => {
                                        let _ = event_tx.send(RealtimeEvent::Disconnected { reason: "stream ended".into() });
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    warn!("Zalo WebSocket connect failed ({raw_ep}): {e}");
                    let _ = event_tx.send(RealtimeEvent::Disconnected {
                        reason: e.to_string(),
                    });
                }
            }

            retry_count += 1;
            if let Some(max_r) = config.max_retries {
                if retry_count > max_r {
                    break;
                }
            }
            endpoint_idx = (endpoint_idx + 1) % config.ws_urls.len();
            let delay = BACKOFF_MS[(retry_count - 1).min(BACKOFF_MS.len() - 1)];
            tokio::select! {
                _ = shutdown_rx.recv() => break,
                _ = tokio::time::sleep(Duration::from_millis(delay)) => {}
            }
        }
    });

    (
        SocketHandle {
            outbound_tx,
            shutdown_tx,
        },
        event_rx,
    )
}

fn build_ws_request(
    url: &str,
    domain: &str,
    cookie_header: &str,
) -> Result<tokio_tungstenite::tungstenite::http::Request<()>> {
    let mut req = url.into_client_request().context("build WS request")?;
    let headers = req.headers_mut();
    headers.insert(
        "User-Agent",
        HeaderValue::from_static(client_type::USER_AGENT),
    );
    if let Ok(origin) = HeaderValue::from_str(&format!("https://chat.{domain}")) {
        headers.insert("Origin", origin);
    }
    if !cookie_header.is_empty() {
        if let Ok(ck) = HeaderValue::from_str(cookie_header) {
            headers.insert("Cookie", ck);
        }
    }
    Ok(req)
}

fn dispatch_decoded_frame(frame: &WireFrame, tx: &mpsc::UnboundedSender<RealtimeEvent>) {
    let cmd = frame.cmd as i32;
    match cmd {
        signal_cmd::PUSH_MSG_1_1 | signal_cmd::PUSH_MSG_GROUP => {
            let is_group = cmd == signal_cmd::PUSH_MSG_GROUP;
            let list_key = if is_group { "groupMsgs" } else { "msgs" };
            if let Some(arr) = frame.data.get(list_key).and_then(|v| v.as_array()) {
                for m in arr {
                    if let Some(parsed) = parse_push_message(m, is_group) {
                        let _ = tx.send(RealtimeEvent::IncomingMessage(parsed));
                    }
                }
            } else if let Some(parsed) = parse_push_message(&frame.data, is_group) {
                let _ = tx.send(RealtimeEvent::IncomingMessage(parsed));
            }
        }
        signal_cmd::PUSH_STATUS_1_1 | signal_cmd::PUSH_STATUS_GROUP => {
            let conv_id = frame.data["convId"]
                .as_str()
                .or_else(|| frame.data["toUid"].as_str())
                .unwrap_or_default()
                .to_string();
            let msg_id = frame.data["msgId"].as_str().unwrap_or_default().to_string();
            let status = frame.data["status"]
                .as_i64()
                .unwrap_or(msg_type::STATUS_SEEN as i64) as i32;
            let _ = tx.send(RealtimeEvent::MessageStatusUpdate {
                conv_id,
                msg_id,
                status,
            });
        }
        signal_cmd::CTRL_PUSH_REACT => {
            let conv_id = frame.data["convId"].as_str().unwrap_or_default().to_string();
            let reaction = Reaction {
                msg_id: frame.data["msgId"].as_str().unwrap_or_default().to_string(),
                user_id: frame.data["uidFrom"].as_str().unwrap_or_default().to_string(),
                icon: frame.data["rIcon"].as_str().unwrap_or("❤️").to_string(),
                count: frame.data["count"].as_u64().unwrap_or(1) as u32,
            };
            let _ = tx.send(RealtimeEvent::ReactionUpdate { conv_id, reaction });
        }
        signal_cmd::CTRL_ACTION => {
            if let Some(act) = frame.data["act"].as_str() {
                if act == "typing" {
                    let _ = tx.send(RealtimeEvent::TypingIndicator {
                        conv_id: frame.data["convId"].as_str().unwrap_or_default().into(),
                        user_id: frame.data["uid"].as_str().unwrap_or_default().into(),
                        is_typing: true,
                    });
                } else if act == "undo" {
                    let _ = tx.send(RealtimeEvent::MessageRecalled {
                        conv_id: frame.data["convId"].as_str().unwrap_or_default().into(),
                        msg_id: frame.data["msgId"].as_str().unwrap_or_default().into(),
                    });
                }
            }
        }
        signal_cmd::CTRL_PULL_VOIP => {
            let _ = tx.send(RealtimeEvent::CallSignal {
                call_id: frame.data["callId"].as_str().unwrap_or_default().into(),
                from_uid: frame.data["fromUid"].as_str().unwrap_or_default().into(),
                action: frame.data["action"].as_str().unwrap_or("ring").into(),
                payload: frame.data.clone(),
            });
        }
        _ => {
            let _ = tx.send(RealtimeEvent::RawFrame {
                cmd: frame.cmd,
                sub_cmd: frame.sub_cmd,
                data: frame.data.clone(),
            });
        }
    }
}

fn parse_push_message(v: &Value, is_group: bool) -> Option<Message> {
    let msg_id = v
        .get("msgId")
        .and_then(|x| x.as_str().map(|s| s.to_string()).or_else(|| x.as_i64().map(|n| n.to_string())))?;
    let from_uid = v["uidFrom"]
        .as_str()
        .or_else(|| v["fromUid"].as_str())
        .unwrap_or("unknown")
        .to_string();
    let raw_to = v["idTo"]
        .as_str()
        .or_else(|| v["toUid"].as_str())
        .unwrap_or(&from_uid);
    let conv_id = if is_group && !raw_to.starts_with('g') {
        format!("g{raw_to}")
    } else if !is_group && raw_to == "0" {
        from_uid.clone()
    } else {
        raw_to.to_string()
    };
    let content = match v.get("content") {
        Some(Value::String(s)) => s.clone(),
        Some(other) => other
            .get("title")
            .and_then(|t| t.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| other.to_string()),
        None => String::new(),
    };
    let ts = v["ts"]
        .as_i64()
        .or_else(|| v["ts"].as_str().and_then(|s| s.parse().ok()))
        .unwrap_or_else(|| Utc::now().timestamp_millis());

    Some(Message {
        msg_id,
        cli_msg_id: v["cliMsgId"].as_str().unwrap_or_default().to_string(),
        conv_id,
        from_uid,
        sender_name: v["dName"].as_str().unwrap_or("Zalo User").to_string(),
        msg_type: v["msgType"].as_i64().unwrap_or(msg_type::TEXT as i64) as i32,
        content,
        timestamp_ms: ts,
        status: msg_type::STATUS_DELIVERED,
        is_outgoing: false,
        is_recalled: false,
        is_starred: false,
        is_pinned: false,
        e2ee_status: v["e2eeStatus"].as_i64().unwrap_or(0) as i32,
        quote: None,
        mentions: vec![],
        reactions: vec![],
        attachment: None,
        poll: None,
        sticker_id: None,
        ttl_secs: v["ttl"].as_i64().unwrap_or(0),
    })
}
