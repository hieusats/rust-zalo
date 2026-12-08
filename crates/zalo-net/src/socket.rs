//! High-performance realtime WebSocket engine matching Zalo PC 26.11.12's `WebsocketManager`
//! (`sync-v2-sub-worker`).
//!
//! Features:
//! - Multi-endpoint rotation (`zpw_ws`) with backoff + fatal auth/kickout termination (`AuthExpired`)
//! - Binary 4-byte LE header framing (`[ver, cmd_lo, cmd_hi, subCmd]`)
//! - `WireFrame::decode_server_frame_detailed` with double-envelope unwrap & inner error handling
//! - `AUTHEN` (cmd 1) `cipherKey` capture + automatic offline queue pulling (`qCmds`/`ctrl_qCmds`) & pagination (`more`)
//! - `PING`/`PONG` (cmd 2) heartbeat with exact `eventId` RTT matching & 5s `PING_TIMEOUT` watchdog
//! - `HAS_MSG` (533) automatic `GET_MSG` (570) batching in chunks of 20
//! - Complete inbound push decoders (1:1/group routing, string `msgType`, numeric IDs, `chat.undo`,
//!   rich attachments/quotes/mentions/polls/stickers, `delivereds`/`seens`/`groupSeens`,
//!   brace-less typing, `online_status`, `reacts`/`reactGroups`, `controls`/`voip`, E2EE, cloud, clear unreads)

use anyhow::{Context, Result};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use parking_lot::RwLock;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tracing::{debug, info, warn};

use zalo_protocol::constants::{client_type, limits, msg_type, signal_cmd, socket_err, socket_sub_cmd};
use zalo_protocol::frame::WireFrame;
use zalo_protocol::models::{
    Attachment, Mention, Message, Poll, PollOption, QuoteRef, Reaction, RealtimeEvent,
};

/// Default Zalo PC `PING_TIMEOUT` watchdog duration (5 seconds).
pub const DEFAULT_PING_TIMEOUT_MS: u64 = 5_000;
/// Maximum number of message IDs requested per `GET_MSG` (570) frame (`max_msg_get = 20`).
pub const MAX_GET_MSG_BATCH: usize = 20;

#[derive(Debug, Clone)]
pub struct SocketConfig {
    pub ws_urls: Vec<String>,
    pub cookie_header: String,
    pub domain: String,
    pub ping_interval_secs: u64,
    pub max_retries: Option<usize>,
}

impl Default for SocketConfig {
    fn default() -> Self {
        Self {
            ws_urls: Vec::new(),
            cookie_header: String::new(),
            domain: "zalo.me".to_string(),
            ping_interval_secs: 25,
            max_retries: None,
        }
    }
}

impl SocketConfig {
    /// Attach the authenticated user's UID for accurate 1:1 `conv_id` and `is_outgoing` routing.
    pub fn with_uid(self, my_uid: impl Into<String>) -> SocketLaunchConfig {
        SocketLaunchConfig::from(self).with_uid(my_uid)
    }

    /// Attach the user's Cloud / Send2Me ID for self-message routing.
    pub fn with_send2me_id(self, send2me_id: impl Into<String>) -> SocketLaunchConfig {
        SocketLaunchConfig::from(self).with_send2me_id(send2me_id)
    }

    /// Override the PING watchdog timeout in milliseconds (default: 5000ms).
    pub fn with_ping_timeout_ms(self, timeout_ms: u64) -> SocketLaunchConfig {
        SocketLaunchConfig::from(self).with_ping_timeout_ms(timeout_ms)
    }
}

/// Extended socket launch configuration preserving backward compatibility with `SocketConfig` literals.
#[derive(Debug, Clone)]
pub struct SocketLaunchConfig {
    pub config: SocketConfig,
    pub my_uid: Option<String>,
    pub send2me_id: Option<String>,
    pub ping_timeout_ms: u64,
}

impl From<SocketConfig> for SocketLaunchConfig {
    fn from(config: SocketConfig) -> Self {
        Self {
            config,
            my_uid: None,
            send2me_id: None,
            ping_timeout_ms: DEFAULT_PING_TIMEOUT_MS,
        }
    }
}

impl SocketLaunchConfig {
    pub fn with_uid(mut self, my_uid: impl Into<String>) -> Self {
        let uid = my_uid.into();
        self.my_uid = if uid.is_empty() { None } else { Some(uid) };
        self
    }

    pub fn with_send2me_id(mut self, send2me_id: impl Into<String>) -> Self {
        let id = send2me_id.into();
        self.send2me_id = if id.is_empty() { None } else { Some(id) };
        self
    }

    pub fn with_ping_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.ping_timeout_ms = timeout_ms.max(50);
        self
    }
}

#[derive(Debug, Default)]
struct IdentityState {
    my_uid: Option<String>,
    send2me_id: Option<String>,
}

pub struct SocketHandle {
    outbound_tx: mpsc::UnboundedSender<WireFrame>,
    shutdown_tx: mpsc::UnboundedSender<()>,
    identity: Arc<RwLock<IdentityState>>,
    req_id_seq: Arc<AtomicU64>,
}

impl SocketHandle {
    pub fn send_frame(&self, frame: WireFrame) -> Result<()> {
        self.outbound_tx
            .send(frame)
            .map_err(|_| anyhow::anyhow!("socket engine closed"))
    }

    /// Send a typed E2EE WebSocket command frame (`540`..`582`, etc.).
    pub fn send_e2ee_cmd(&self, cmd: i32, sub_cmd: i32, payload: Value) -> Result<()> {
        self.send_frame(WireFrame::with_sub_cmd(cmd, sub_cmd, payload))
    }

    /// Request missing/batched messages via `GET_MSG` (cmd 570, subCmd 0), automatically
    /// splitting `ids` into chunks of at most 20 items to match Zalo's `max_msg_get`.
    pub fn send_get_msg(&self, queue_id: Value, ids: Vec<Value>) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        for chunk in ids.chunks(MAX_GET_MSG_BATCH) {
            let req_id = self.req_id_seq.fetch_add(1, Ordering::Relaxed);
            let frame = WireFrame::with_sub_cmd(
                signal_cmd::GET_MSG,
                0,
                json!({
                    "queueId": queue_id,
                    "ids": chunk,
                    "lastId": "1",
                    "reqId": req_id,
                }),
            );
            self.send_frame(frame)?;
        }
        Ok(())
    }

    pub fn request_mobile_sync(&self) -> Result<()> {
        self.request_mobile_sync_with_data(json!({}))
    }

    pub fn request_mobile_sync_with_data(&self, data: Value) -> Result<()> {
        if self.outbound_tx.is_closed() {
            return Ok(());
        }
        let wake_req_id = self.req_id_seq.fetch_add(1, Ordering::Relaxed);
        let _ = self.outbound_tx.send(WireFrame::with_sub_cmd(
            signal_cmd::SYNC_MESSAGE_REQUEST,
            0,
            json!({ "data": data }),
        ));
        let _ = self.outbound_tx.send(WireFrame::with_sub_cmd(
            signal_cmd::SYNC_MESSAGE_REQUEST_MOBILE_WAKE_UP,
            0,
            json!({ "reqId": wake_req_id }),
        ));
        Ok(())
    }

    pub fn set_my_uid(&self, uid: impl Into<String>) {
        let uid = uid.into();
        self.identity.write().my_uid = if uid.is_empty() { None } else { Some(uid) };
    }

    pub fn set_send2me_id(&self, id: impl Into<String>) {
        let id = id.into();
        self.identity.write().send2me_id = if id.is_empty() { None } else { Some(id) };
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(());
    }
}

/// Spawn the asynchronous WebSocket loop onto the current Tokio runtime.
pub fn spawn_socket_engine(
    config: impl Into<SocketLaunchConfig>,
) -> (SocketHandle, mpsc::UnboundedReceiver<RealtimeEvent>) {
    let rt = tokio::runtime::Handle::current();
    spawn_socket_engine_on(&rt, config)
}

/// Spawn the asynchronous WebSocket loop onto an explicit Tokio runtime handle
/// (safe to call from non-Tokio GUI main threads such as CPUI / winit).
pub fn spawn_socket_engine_on(
    rt: &tokio::runtime::Handle,
    launch: impl Into<SocketLaunchConfig>,
) -> (SocketHandle, mpsc::UnboundedReceiver<RealtimeEvent>) {
    let launch = launch.into();
    let config = launch.config;
    let ping_timeout = Duration::from_millis(launch.ping_timeout_ms);

    let (event_tx, event_rx) = mpsc::unbounded_channel();
    let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<WireFrame>();
    let (shutdown_tx, mut shutdown_rx) = mpsc::unbounded_channel::<()>();
    let identity = Arc::new(RwLock::new(IdentityState {
        my_uid: launch.my_uid,
        send2me_id: launch.send2me_id,
    }));
    let req_id_seq = Arc::new(AtomicU64::new(1));

    let identity_task = identity.clone();
    let req_id_task = req_id_seq.clone();

    rt.spawn(async move {
        let mut endpoint_idx = 0usize;
        let mut retry_count = 0usize;
        let mut pending_outbound: Vec<WireFrame> = Vec::new();
        const BACKOFF_MS: [u64; 5] = [1000, 3000, 8000, 15000, 30000];

        loop {
            match shutdown_rx.try_recv() {
                Ok(()) | Err(mpsc::error::TryRecvError::Disconnected) => break,
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
            if config.ws_urls.is_empty() {
                let _ = event_tx.send(RealtimeEvent::Disconnected {
                    reason: "No zpw_ws endpoints configured".into(),
                });
                break;
            }

            let raw_ep = &config.ws_urls[endpoint_idx % config.ws_urls.len()];
            let now_ms = Utc::now().timestamp_millis();
            let full_url = match build_ws_url(raw_ep, now_ms) {
                Ok(u) => u,
                Err(e) => {
                    warn!("Invalid WebSocket endpoint ({raw_ep}): {e}");
                    break;
                }
            };

            debug!("Connecting Zalo WebSocket: {full_url}");
            let req = match build_ws_request(&full_url, &config.domain, &config.cookie_header) {
                Ok(r) => r,
                Err(e) => {
                    warn!("Invalid WebSocket request: {e}");
                    break;
                }
            };

            let connect_res = tokio::select! {
                _ = shutdown_rx.recv() => break,
                res = tokio_tungstenite::connect_async(req) => res,
            };

            match connect_res {
                Ok((mut ws, _)) => {
                    info!("Zalo WebSocket connected to {raw_ep}");
                    retry_count = 0;
                    let _ = event_tx.send(RealtimeEvent::Connected {
                        endpoint: raw_ep.clone(),
                    });

                    let mut cipher_key: Option<String> = None;
                    let mut authenticated = false;
                    let mut last_ping_sent: Option<(i64, Instant)> = None;
                    let mut last_ping_event_id: i64 = 0;
                    let mut ping_deadline: Option<tokio::time::Instant> = None;
                    let mut offline_queues: HashMap<(u16, u8), String> = HashMap::new();
                    let mut ping_interval = tokio::time::interval(Duration::from_secs(
                        config.ping_interval_secs.max(1),
                    ));
                    ping_interval.tick().await; // consume initial tick

                    loop {
                        tokio::select! {
                            _ = shutdown_rx.recv() => {
                                let _ = ws.close(None).await;
                                return;
                            }
                            _ = sleep_until_opt(ping_deadline) => {
                                warn!("Zalo WebSocket PING_TIMEOUT after {}ms — reconnecting", ping_timeout.as_millis());
                                let _ = event_tx.send(RealtimeEvent::Disconnected {
                                    reason: format!("PING_TIMEOUT ({}ms)", ping_timeout.as_millis()),
                                });
                                let _ = ws.close(None).await;
                                break;
                            }
                            _ = ping_interval.tick() => {
                                if authenticated {
                                    let event_id = Utc::now()
                                        .timestamp_millis()
                                        .max(last_ping_event_id + 1);
                                    last_ping_event_id = event_id;
                                    let ping = WireFrame::with_sub_cmd(
                                        signal_cmd::PING,
                                        socket_sub_cmd::KEEP_CONNECTION,
                                        json!({ "eventId": event_id }),
                                    );
                                    if ws.send(WsMsg::Binary(ping.encode().into())).await.is_ok() {
                                        last_ping_sent = Some((event_id, Instant::now()));
                                        ping_deadline = Some(tokio::time::Instant::now() + ping_timeout);
                                    } else {
                                        break;
                                    }
                                }
                            }
                            Some(frame) = outbound_rx.recv() => {
                                if authenticated {
                                    if frame.cmd as i32 == signal_cmd::PING {
                                        let event_id = frame
                                            .data
                                            .get("eventId")
                                            .and_then(|v| v.as_i64())
                                            .unwrap_or_else(|| Utc::now().timestamp_millis());
                                        last_ping_sent = Some((event_id, Instant::now()));
                                        ping_deadline = Some(tokio::time::Instant::now() + ping_timeout);
                                    }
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
                                        match WireFrame::decode_server_frame_detailed(&bytes, cipher_key.as_deref()) {
                                            Ok(detailed) => {
                                                if let Some(k) = detailed.new_cipher_key {
                                                    cipher_key = Some(k);
                                                }
                                                let frame = detailed.frame;
                                                let cmd = frame.cmd as i32;

                                                let is_fatal_auth = cmd == signal_cmd::MAX_CONNECTION
                                                    || detailed.error_code == client_type::ERR_KICKOUT
                                                    || frame
                                                        .data
                                                        .get("error_code")
                                                        .and_then(|v| v.as_i64())
                                                        == Some(client_type::ERR_KICKOUT as i64);

                                                if is_fatal_auth {
                                                    warn!(
                                                        "Zalo WebSocket fatal auth/kickout (cmd={cmd}, error_code={}) — stopping reconnect loop",
                                                        detailed.error_code
                                                    );
                                                    let _ = event_tx.send(RealtimeEvent::AuthExpired);
                                                    let _ = ws.close(None).await;
                                                    return;
                                                }

                                                if cmd == signal_cmd::AUTHEN {
                                                    authenticated = true;
                                                    let uid = json_id_str(&frame.data["uid"]);
                                                    if !uid.is_empty() {
                                                        let mut id_st = identity_task.write();
                                                        if id_st.my_uid.is_none() {
                                                            id_st.my_uid = Some(uid.clone());
                                                        }
                                                    }
                                                    let _ = event_tx.send(RealtimeEvent::Authenticated {
                                                        uid,
                                                        cipher_key_present: cipher_key.is_some(),
                                                    });

                                                    let q_cmds = frame
                                                        .data
                                                        .get("qCmds")
                                                        .and_then(|v| v.as_array())
                                                        .cloned()
                                                        .unwrap_or_default();
                                                    let ctrl_q_cmds = frame
                                                        .data
                                                        .get("ctrl_qCmds")
                                                        .and_then(|v| v.as_array())
                                                        .cloned()
                                                        .unwrap_or_default();

                                                    if !q_cmds.is_empty() || !ctrl_q_cmds.is_empty() {
                                                        let _ = event_tx.send(
                                                            RealtimeEvent::AuthenticatedQueues {
                                                                q_cmds: q_cmds.clone(),
                                                                ctrl_q_cmds: ctrl_q_cmds.clone(),
                                                            },
                                                        );

                                                        for entry in q_cmds.iter().chain(ctrl_q_cmds.iter()) {
                                                            if let Some(q_cmd) = entry.get("cmd").and_then(|v| v.as_i64()) {
                                                                let q_sub = entry
                                                                    .get("subCmd")
                                                                    .and_then(|v| v.as_i64())
                                                                    .unwrap_or(socket_sub_cmd::DEFAULT as i64)
                                                                    as u8;
                                                                let init_last = json_id_str(&entry["lastId"]);
                                                                let last_id = if init_last.is_empty() {
                                                                    "1".to_string()
                                                                } else {
                                                                    init_last
                                                                };
                                                                offline_queues.insert((q_cmd as u16, q_sub), last_id.clone());
                                                                let req_id = req_id_task.fetch_add(1, Ordering::Relaxed);
                                                                let pull = WireFrame::with_sub_cmd(
                                                                    q_cmd as i32,
                                                                    q_sub as i32,
                                                                    json!({
                                                                        "first": true,
                                                                        "reqId": req_id,
                                                                        "lastId": last_id,
                                                                        "preIds": [],
                                                                    }),
                                                                );
                                                                let _ = ws.send(WsMsg::Binary(pull.encode().into())).await;
                                                            }
                                                        }
                                                    }

                                                    // Flush queued outbound frames
                                                    for pf in pending_outbound.drain(..) {
                                                        if pf.cmd as i32 == signal_cmd::PING {
                                                            let event_id = pf
                                                                .data
                                                                .get("eventId")
                                                                .and_then(|v| v.as_i64())
                                                                .unwrap_or_else(|| Utc::now().timestamp_millis());
                                                            last_ping_sent = Some((event_id, Instant::now()));
                                                            ping_deadline = Some(tokio::time::Instant::now() + ping_timeout);
                                                        }
                                                        let _ = ws.send(WsMsg::Binary(pf.encode().into())).await;
                                                    }
                                                } else if cmd == signal_cmd::PING {
                                                    let pong_event_id = detailed.event_id.or_else(|| {
                                                        frame.data.get("eventId").and_then(|v| v.as_i64())
                                                    });
                                                    if let Some((sent_id, t0)) = last_ping_sent {
                                                        if pong_event_id.is_none() || pong_event_id == Some(sent_id) {
                                                            last_ping_sent = None;
                                                            ping_deadline = None;
                                                            let _ = event_tx.send(RealtimeEvent::Pong {
                                                                rtt_ms: t0.elapsed().as_secs_f64() * 1000.0,
                                                            });
                                                        } else {
                                                            debug!(
                                                                "Ignoring PONG eventId={pong_event_id:?}; awaiting {sent_id}"
                                                            );
                                                        }
                                                    }
                                                } else if cmd == signal_cmd::HAS_MSG {
                                                    let queue_id_val = frame
                                                        .data
                                                        .get("queueId")
                                                        .cloned()
                                                        .unwrap_or(Value::Null);
                                                    let ids_arr = frame
                                                        .data
                                                        .get("ids")
                                                        .and_then(|v| v.as_array())
                                                        .cloned()
                                                        .unwrap_or_default();
                                                    let queue_id_str = format_queue_id(&queue_id_val);
                                                    let id_strings: Vec<String> = ids_arr
                                                        .iter()
                                                        .filter_map(|item| {
                                                            let s = if item.is_object() {
                                                                let m = json_id_str(&item["msgId"]);
                                                                if !m.is_empty() {
                                                                    m
                                                                } else {
                                                                    json_id_str(&item["id"])
                                                                }
                                                            } else {
                                                                json_id_str(item)
                                                            };
                                                            if s.is_empty() { None } else { Some(s) }
                                                        })
                                                        .collect();
                                                    let _ = event_tx.send(RealtimeEvent::HasMessages {
                                                        queue_id: queue_id_str,
                                                        ids: id_strings,
                                                    });

                                                    let q_key = queue_id_val
                                                        .get("cmd")
                                                        .and_then(|v| v.as_i64())
                                                        .map(|c| {
                                                            let sc = queue_id_val
                                                                .get("subCmd")
                                                                .and_then(|v| v.as_i64())
                                                                .unwrap_or(1) as u8;
                                                            (c as u16, sc)
                                                        });
                                                    let last_id = q_key
                                                        .and_then(|k| offline_queues.get(&k).cloned())
                                                        .unwrap_or_else(|| "1".to_string());

                                                    for chunk in ids_arr.chunks(MAX_GET_MSG_BATCH) {
                                                        let req_id = req_id_task.fetch_add(1, Ordering::Relaxed);
                                                        let get_msg = WireFrame::with_sub_cmd(
                                                            signal_cmd::GET_MSG,
                                                            0,
                                                            json!({
                                                                "queueId": queue_id_val,
                                                                "ids": chunk,
                                                                "lastId": last_id,
                                                                "reqId": req_id,
                                                            }),
                                                        );
                                                        let _ = ws.send(WsMsg::Binary(get_msg.encode().into())).await;
                                                    }
                                                } else {
                                                    let (my_uid_snap, send2me_snap) = {
                                                        let id_st = identity_task.read();
                                                        (id_st.my_uid.clone(), id_st.send2me_id.clone())
                                                    };
                                                    dispatch_decoded_frame_with_identity(
                                                        &frame,
                                                        my_uid_snap.as_deref(),
                                                        send2me_snap.as_deref(),
                                                        &event_tx,
                                                    );

                                                    let q_key = (frame.cmd, frame.sub_cmd);
                                                    if offline_queues.contains_key(&q_key) || is_offline_pull_cmd(cmd) {
                                                        let next_last_id = {
                                                            let a = json_id_str(&frame.data["lastActionId"]);
                                                            if !a.is_empty() {
                                                                a
                                                            } else {
                                                                json_id_str(&frame.data["lastId"])
                                                            }
                                                        };
                                                        if !next_last_id.is_empty() {
                                                            offline_queues.insert(q_key, next_last_id);
                                                        }
                                                        let has_more = frame
                                                            .data
                                                            .get("more")
                                                            .map(|v| {
                                                                v.as_bool() == Some(true)
                                                                    || v.as_i64() == Some(1)
                                                            })
                                                            .unwrap_or(false);
                                                        if has_more {
                                                            let last_id = offline_queues
                                                                .get(&q_key)
                                                                .cloned()
                                                                .unwrap_or_else(|| "1".to_string());
                                                            let req_id =
                                                                req_id_task.fetch_add(1, Ordering::Relaxed);
                                                            let next_pull = WireFrame::with_sub_cmd(
                                                                frame.cmd as i32,
                                                                frame.sub_cmd as i32,
                                                                json!({
                                                                    "first": false,
                                                                    "reqId": req_id,
                                                                    "lastId": last_id,
                                                                    "preIds": [],
                                                                }),
                                                            );
                                                            let _ = ws
                                                                .send(WsMsg::Binary(next_pull.encode().into()))
                                                                .await;
                                                        }
                                                    }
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
                                        if let Some(cf) = &c {
                                            let code_u16: u16 = cf.code.into();
                                            if is_fatal_close_code(code_u16) {
                                                warn!(
                                                    "Zalo WebSocket closed with fatal auth code {code_u16} ({}) — stopping reconnect loop",
                                                    cf.reason
                                                );
                                                let _ = event_tx.send(RealtimeEvent::AuthExpired);
                                                return;
                                            }
                                        }
                                        let reason = c
                                            .map(|f| format!("code={} {}", f.code, f.reason))
                                            .unwrap_or_else(|| "closed".into());
                                        let _ = event_tx.send(RealtimeEvent::Disconnected { reason });
                                        break;
                                    }
                                    Some(Err(e)) => {
                                        let _ = event_tx.send(RealtimeEvent::Disconnected {
                                            reason: e.to_string(),
                                        });
                                        break;
                                    }
                                    None => {
                                        let _ = event_tx.send(RealtimeEvent::Disconnected {
                                            reason: "stream ended".into(),
                                        });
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
            identity,
            req_id_seq,
        },
        event_rx,
    )
}

async fn sleep_until_opt(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(dl) => tokio::time::sleep_until(dl).await,
        None => std::future::pending::<()>().await,
    }
}

fn is_fatal_close_code(code: u16) -> bool {
    matches!(
        code as i32,
        socket_err::NOT_AUTHENTICATED
            | socket_err::READ_MAX_CONNECTION
            | socket_err::KICK_CONNECTION
    )
}

fn is_offline_pull_cmd(cmd: i32) -> bool {
    matches!(
        cmd,
        signal_cmd::PULL_MSG_1_1
            | signal_cmd::PULL_MSG_GROUP
            | signal_cmd::RECEIVE_GROUP_OFFLINE
            | signal_cmd::SESSION_OFFLINE
            | signal_cmd::SESSION_OFFLINE_WEB
            | signal_cmd::PULL_LIST_INTERACTIVE_FILE
            | signal_cmd::CTRL_PULL_CTRL
            | signal_cmd::CTRL_PULL_REACT
            | signal_cmd::CTRL_PULL_REACT_BIG_GR
    )
}

fn is_e2ee_cmd(cmd: i32) -> bool {
    matches!(
        cmd,
        signal_cmd::RECEIVE_GROUP_OFFLINE
            | signal_cmd::SESSION_OFFLINE..=signal_cmd::OFFLINE_ACK_GROUP
            | signal_cmd::PUSH_MISS_E2EE
            | signal_cmd::E2EE_SUBMIT_BUNDLE..=signal_cmd::E2EE_GET_KEY_ID
            | signal_cmd::E2EE_DISABLE..=signal_cmd::E2EE_DOWNGRADE_GROUP
    )
}

fn format_queue_id(v: &Value) -> String {
    if let Some(s) = v.as_str() {
        return s.to_string();
    }
    if let Some(obj) = v.as_object() {
        if let Some(name) = obj.get("queueName").and_then(|x| x.as_str()) {
            if !name.is_empty() {
                return name.to_string();
            }
        }
        if let Some(cmd) = obj.get("cmd").and_then(|x| x.as_i64()) {
            let sub = obj.get("subCmd").and_then(|x| x.as_i64()).unwrap_or(1);
            return format!("{cmd}_{sub}");
        }
    }
    json_id_str(v)
}

/// Extract an identifier from a JSON value accepting strings, signed integers, and unsigned integers.
pub(crate) fn json_id_str(v: &Value) -> String {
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

fn json_i64(v: &Value) -> Option<i64> {
    v.as_i64()
        .or_else(|| v.as_u64().map(|n| n as i64))
        .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
}

fn prefix_group_id(raw: &str) -> String {
    if raw.is_empty() || raw.starts_with(limits::GROUPID_PREFIX) {
        raw.to_string()
    } else {
        format!("{}{raw}", limits::GROUPID_PREFIX)
    }
}

fn parse_maybe_json(v: &Value) -> Value {
    if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                return parsed;
            }
        }
    }
    v.clone()
}

fn build_ws_url(raw_ep: &str, now_ms: i64) -> Result<String> {
    let mut parsed = url::Url::parse(raw_ep.trim()).context("parse WS endpoint URL")?;
    if parsed.path().is_empty() {
        parsed.set_path("/");
    }
    parsed
        .query_pairs_mut()
        .append_pair("zpw_ver", &client_type::CLIENT_VERSION.to_string())
        .append_pair("zpw_type", &client_type::API_TYPE_DESKTOP.to_string())
        .append_pair("t", &now_ms.to_string());
    Ok(parsed.into())
}

fn build_ws_request(
    url: &str,
    domain: &str,
    cookie_header: &str,
) -> Result<tokio_tungstenite::tungstenite::http::Request<()>> {
    let mut parsed = url::Url::parse(url.trim()).context("parse WS request URL")?;
    if parsed.path().is_empty() {
        parsed.set_path("/");
    }
    let normalized: String = parsed.into();
    let mut req = normalized.into_client_request().context("build WS request")?;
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

/// Pure inbound frame dispatcher (exposed for unit/integration verification as well as runtime loop).
pub fn dispatch_decoded_frame_with_identity(
    frame: &WireFrame,
    my_uid: Option<&str>,
    send2me_id: Option<&str>,
    tx: &mpsc::UnboundedSender<RealtimeEvent>,
) {
    let cmd = frame.cmd as i32;

    if is_e2ee_cmd(cmd) {
        let _ = tx.send(RealtimeEvent::E2eeFrame {
            cmd: frame.cmd,
            sub_cmd: frame.sub_cmd,
            data: frame.data.clone(),
        });
        return;
    }

    match cmd {
        signal_cmd::PUSH_MSG_1_1
        | signal_cmd::PUSH_MSG_GROUP
        | signal_cmd::PULL_MSG_1_1
        | signal_cmd::PULL_MSG_GROUP
        | signal_cmd::GET_MSG
        | signal_cmd::PUSH_MISS_MSG => {
            let mut handled_any_array = false;
            if let Some(arr) = frame.data.get("msgs").and_then(|v| v.as_array()) {
                handled_any_array = true;
                for m in arr {
                    emit_push_message_event(m, false, my_uid, send2me_id, tx);
                }
            }
            if let Some(arr) = frame.data.get("groupMsgs").and_then(|v| v.as_array()) {
                handled_any_array = true;
                for m in arr {
                    emit_push_message_event(m, true, my_uid, send2me_id, tx);
                }
            }
            // Some offline/get_msg frames piggyback status updates or clearUnreads
            if frame.data.get("delivereds").is_some()
                || frame.data.get("seens").is_some()
                || frame.data.get("groupSeens").is_some()
            {
                handled_any_array = true;
                dispatch_status_frame(&frame.data, cmd == signal_cmd::PUSH_MSG_GROUP || cmd == signal_cmd::PULL_MSG_GROUP, tx);
            }
            if !handled_any_array
                && matches!(cmd, signal_cmd::PUSH_MSG_1_1 | signal_cmd::PUSH_MSG_GROUP)
            {
                emit_push_message_event(
                    &frame.data,
                    cmd == signal_cmd::PUSH_MSG_GROUP,
                    my_uid,
                    send2me_id,
                    tx,
                );
            }
        }
        signal_cmd::PUSH_STATUS_1_1 | signal_cmd::PUSH_STATUS_GROUP => {
            dispatch_status_frame(&frame.data, cmd == signal_cmd::PUSH_STATUS_GROUP, tx);
        }
        signal_cmd::CLEAR_UNREADS_1_1 | signal_cmd::CLEAR_UNREADS_GROUP => {
            let is_group = cmd == signal_cmd::CLEAR_UNREADS_GROUP;
            dispatch_clear_unreads(&frame.data, is_group, tx);
        }
        signal_cmd::CTRL_PUSH_REACT
        | signal_cmd::CTRL_PUSH_CLEAR_REACT
        | signal_cmd::CTRL_PULL_REACT
        | signal_cmd::CTRL_PULL_REACT_BIG_GR => {
            let force_remove = cmd == signal_cmd::CTRL_PUSH_CLEAR_REACT;
            dispatch_reactions(&frame.data, force_remove, my_uid, tx);
        }
        signal_cmd::CTRL_ACTION => {
            dispatch_ctrl_actions(&frame.data, my_uid, tx);
        }
        signal_cmd::CTRL_PUSH_CTRL | signal_cmd::CTRL_PULL_CTRL => {
            dispatch_controls(&frame.data, my_uid, tx);
        }
        signal_cmd::CTRL_PULL_VOIP => {
            let _ = tx.send(RealtimeEvent::CallSignal {
                call_id: json_id_str(&frame.data["callId"]),
                from_uid: json_id_str(&frame.data["fromUid"]),
                action: frame.data["action"].as_str().unwrap_or("ring").into(),
                payload: frame.data.clone(),
            });
        }
        signal_cmd::CLOUD_PUSH
        | signal_cmd::CLOUD_NEED_VERIFY
        | 622
        | signal_cmd::CLOUD_DONE_MIGRATE => {
            let _ = tx.send(RealtimeEvent::CloudPush {
                data: frame.data.clone(),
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

fn emit_push_message_event(
    v: &Value,
    is_group: bool,
    my_uid: Option<&str>,
    send2me_id: Option<&str>,
    tx: &mpsc::UnboundedSender<RealtimeEvent>,
) {
    let mt = msg_type::from_json_value(&v["msgType"]);
    if mt == msg_type::UNDO {
        let (conv_id, _, _) = resolve_message_routing(v, is_group, my_uid, send2me_id);
        let content_val = parse_maybe_json(v.get("content").unwrap_or(&Value::Null));
        let params_val = content_val
            .get("params")
            .map(parse_maybe_json)
            .unwrap_or(Value::Null);

        let target_msg_id = [
            json_id_str(&content_val["globalMsgId"]),
            json_id_str(&params_val["globalMsgId"]),
            json_id_str(&content_val["cliMsgId"]),
            json_id_str(&params_val["cliMsgId"]),
            json_id_str(&content_val["msgId"]),
            json_id_str(&v["msgId"]),
        ]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or_default();

        if !target_msg_id.is_empty() {
            let _ = tx.send(RealtimeEvent::MessageRecalled {
                conv_id,
                msg_id: target_msg_id,
            });
            return;
        }
    }

    if let Some(parsed) = parse_push_message(v, is_group, my_uid, send2me_id) {
        let _ = tx.send(RealtimeEvent::IncomingMessage(parsed));
    }
}

fn dispatch_status_frame(
    data: &Value,
    is_group_cmd: bool,
    tx: &mpsc::UnboundedSender<RealtimeEvent>,
) {
    let mut emitted = false;

    if let Some(delivereds) = data.get("delivereds").and_then(|v| v.as_array()) {
        for item in delivereds {
            let msg_id = json_id_str(&item["msgId"]);
            if msg_id.is_empty() {
                continue;
            }
            let group_id = json_id_str(&item["groupId"]);
            let thread_id = json_id_str(&item["threadId"]);
            let seen_uids = item.get("seenUids").and_then(|v| v.as_array());
            let delivered_uids = item.get("deliveredUids").and_then(|v| v.as_array());
            let conv_id = if !group_id.is_empty() {
                prefix_group_id(&group_id)
            } else if !thread_id.is_empty() {
                if is_group_cmd {
                    prefix_group_id(&thread_id)
                } else {
                    thread_id
                }
            } else if let Some(first_uid) = delivered_uids
                .and_then(|a| a.first())
                .map(json_id_str)
                .filter(|s| !s.is_empty())
            {
                first_uid
            } else if let Some(first_uid) = seen_uids
                .and_then(|a| a.first())
                .map(json_id_str)
                .filter(|s| !s.is_empty())
            {
                first_uid
            } else {
                let id_to = json_id_str(&item["idTo"]);
                if !id_to.is_empty() {
                    id_to
                } else {
                    json_id_str(&item["uidFrom"])
                }
            };

            let is_seen = item
                .get("seen")
                .map(|v| v.as_i64() == Some(1) || v.as_bool() == Some(true))
                .unwrap_or(false)
                || seen_uids.map(|a| !a.is_empty()).unwrap_or(false);
            let status = if is_seen {
                msg_type::STATUS_SEEN
            } else {
                msg_type::STATUS_DELIVERED
            };

            let _ = tx.send(RealtimeEvent::MessageStatusUpdate {
                conv_id,
                msg_id,
                status,
            });
            emitted = true;
        }
    }

    if let Some(seens) = data.get("seens").and_then(|v| v.as_array()) {
        for item in seens {
            let msg_id = {
                let m = json_id_str(&item["msgId"]);
                if !m.is_empty() {
                    m
                } else {
                    json_id_str(&item["lastMsgId"])
                }
            };
            if msg_id.is_empty() {
                continue;
            }
            let group_id = json_id_str(&item["groupId"]);
            let conv_id = if !group_id.is_empty() {
                prefix_group_id(&group_id)
            } else {
                [
                    json_id_str(&item["threadId"]),
                    json_id_str(&item["idTo"]),
                    json_id_str(&item["uidFrom"]),
                    item.get("seenUids")
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .map(json_id_str)
                        .unwrap_or_default(),
                ]
                .into_iter()
                .find(|s| !s.is_empty())
                .unwrap_or_default()
            };
            let _ = tx.send(RealtimeEvent::MessageStatusUpdate {
                conv_id,
                msg_id,
                status: msg_type::STATUS_SEEN,
            });
            emitted = true;
        }
    }

    if let Some(group_seens) = data.get("groupSeens").and_then(|v| v.as_array()) {
        for item in group_seens {
            let msg_id = json_id_str(&item["msgId"]);
            let group_id = {
                let g = json_id_str(&item["groupId"]);
                if !g.is_empty() {
                    g
                } else {
                    json_id_str(&item["grid"])
                }
            };
            if msg_id.is_empty() || group_id.is_empty() {
                continue;
            }
            let _ = tx.send(RealtimeEvent::MessageStatusUpdate {
                conv_id: prefix_group_id(&group_id),
                msg_id,
                status: msg_type::STATUS_SEEN,
            });
            emitted = true;
        }
    }

    if !emitted {
        let msg_id = json_id_str(&data["msgId"]);
        let conv_id = [
            json_id_str(&data["convId"]),
            json_id_str(&data["toUid"]),
            json_id_str(&data["threadId"]),
        ]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or_default();
        if !msg_id.is_empty() || !conv_id.is_empty() {
            let status = json_i64(&data["status"]).unwrap_or(msg_type::STATUS_SEEN as i64) as i32;
            let _ = tx.send(RealtimeEvent::MessageStatusUpdate {
                conv_id,
                msg_id,
                status,
            });
        }
    }
}

fn dispatch_clear_unreads(
    data: &Value,
    is_group: bool,
    tx: &mpsc::UnboundedSender<RealtimeEvent>,
) {
    let mut emitted = false;
    if let Some(arr) = data.get("clearUnreads").and_then(|v| v.as_array()) {
        for item in arr {
            let raw = [
                json_id_str(&item["groupId"]),
                json_id_str(&item["grid"]),
                json_id_str(&item["threadId"]),
                json_id_str(&item["convId"]),
                json_id_str(&item["uid"]),
                json_id_str(&item["id"]),
            ]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or_default();
            if !raw.is_empty() {
                let item_is_group = is_group
                    || !json_id_str(&item["groupId"]).is_empty()
                    || !json_id_str(&item["grid"]).is_empty()
                    || raw.starts_with(limits::GROUPID_PREFIX);
                let conv_id = if item_is_group {
                    prefix_group_id(&raw)
                } else {
                    raw
                };
                let _ = tx.send(RealtimeEvent::ClearUnreads {
                    conv_id,
                    is_group: item_is_group,
                });
                emitted = true;
            }
        }
    }
    if !emitted {
        let raw = [
            json_id_str(&data["groupId"]),
            json_id_str(&data["grid"]),
            json_id_str(&data["threadId"]),
            json_id_str(&data["convId"]),
            json_id_str(&data["uid"]),
            json_id_str(&data["id"]),
        ]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or_default();
        if !raw.is_empty() {
            let conv_id = if is_group { prefix_group_id(&raw) } else { raw };
            let _ = tx.send(RealtimeEvent::ClearUnreads { conv_id, is_group });
        }
    }
}

fn dispatch_ctrl_actions(
    data: &Value,
    my_uid: Option<&str>,
    tx: &mpsc::UnboundedSender<RealtimeEvent>,
) {
    if let Some(actions) = data.get("actions").and_then(|v| v.as_array()) {
        for action in actions {
            let act_type = action["act_type"].as_str().unwrap_or_default().to_string();
            let act = action["act"].as_str().unwrap_or_default().to_string();
            let raw_data = action.get("data").unwrap_or(&Value::Null);

            if act_type == "typing" && (act == "typing" || act == "gtyping") {
                // Authentic Zalo PC quirk: `data` often omits outer `{}` braces, e.g. `"\"uid\":\"123\",\"ts\":\"1733600000\""`
                let parsed = if let Some(s) = raw_data.as_str() {
                    let trimmed = s.trim();
                    let wrapped = if !trimmed.starts_with('{') {
                        format!("{{{trimmed}}}")
                    } else {
                        trimmed.to_string()
                    };
                    serde_json::from_str::<Value>(&wrapped).unwrap_or(Value::Null)
                } else {
                    raw_data.clone()
                };
                let uid = json_id_str(&parsed["uid"]);
                let gid = json_id_str(&parsed["gid"]);
                if !uid.is_empty() && Some(uid.as_str()) != my_uid {
                    let conv_id = if act == "gtyping" || !gid.is_empty() {
                        prefix_group_id(&gid)
                    } else {
                        uid.clone()
                    };
                    let _ = tx.send(RealtimeEvent::TypingIndicator {
                        conv_id,
                        user_id: uid,
                        is_typing: true,
                    });
                }
            } else if act_type == "profile" && act == "online_status" {
                let parsed = parse_maybe_json(raw_data);
                let uid = json_id_str(&parsed["uid"]);
                let last_online = json_i64(&parsed["lastOnline"])
                    .or_else(|| json_i64(&parsed["lastOnlineTime"]))
                    .unwrap_or(0);
                if !uid.is_empty() {
                    let _ = tx.send(RealtimeEvent::FriendPresence {
                        user_id: uid,
                        is_online: true,
                        last_seen_ms: last_online,
                    });
                }
            } else {
                let parsed = parse_maybe_json(raw_data);
                let _ = tx.send(RealtimeEvent::ControlEvent {
                    control_id: String::new(),
                    act_type,
                    act,
                    data: parsed,
                });
            }
        }
        return;
    }

    if let Some(act) = data["act"].as_str() {
        if act == "typing" {
            let _ = tx.send(RealtimeEvent::TypingIndicator {
                conv_id: json_id_str(&data["convId"]),
                user_id: json_id_str(&data["uid"]),
                is_typing: true,
            });
        } else if act == "undo" {
            let _ = tx.send(RealtimeEvent::MessageRecalled {
                conv_id: json_id_str(&data["convId"]),
                msg_id: json_id_str(&data["msgId"]),
            });
        }
    }
}

fn dispatch_reactions(
    data: &Value,
    force_remove: bool,
    my_uid: Option<&str>,
    tx: &mpsc::UnboundedSender<RealtimeEvent>,
) {
    let mut handled = false;

    if let Some(arr) = data.get("reacts").and_then(|v| v.as_array()) {
        handled = true;
        for item in arr {
            emit_reaction_item(item, false, force_remove, my_uid, tx);
        }
    }
    if let Some(arr) = data.get("reactGroups").and_then(|v| v.as_array()) {
        handled = true;
        for item in arr {
            emit_reaction_item(item, true, force_remove, my_uid, tx);
        }
    }

    if !handled {
        let conv_id = json_id_str(&data["convId"]);
        let msg_id = json_id_str(&data["msgId"]);
        let user_id = json_id_str(&data["uidFrom"]);
        let icon = data["rIcon"].as_str().unwrap_or_default().to_string();
        let r_type = json_i64(&data["rType"]).unwrap_or(5);
        if !msg_id.is_empty() {
            if force_remove || r_type == -1 || icon.is_empty() {
                let _ = tx.send(RealtimeEvent::ReactionRemoved {
                    conv_id,
                    msg_id,
                    user_id,
                    icon,
                });
            } else {
                let reaction = Reaction {
                    msg_id,
                    user_id,
                    icon,
                    count: data["count"].as_u64().unwrap_or(1) as u32,
                };
                let _ = tx.send(RealtimeEvent::ReactionUpdate { conv_id, reaction });
            }
        }
    }
}

fn emit_reaction_item(
    item: &Value,
    is_group: bool,
    force_remove: bool,
    my_uid: Option<&str>,
    tx: &mpsc::UnboundedSender<RealtimeEvent>,
) {
    let from_uid = json_id_str(&item["uidFrom"]);
    let raw_to = {
        let t = json_id_str(&item["idTo"]);
        if !t.is_empty() {
            t
        } else {
            json_id_str(&item["grid"])
        }
    };
    let conv_id = if is_group {
        prefix_group_id(&raw_to)
    } else if from_uid == "0" || Some(from_uid.as_str()) == my_uid {
        raw_to
    } else if !from_uid.is_empty() {
        from_uid.clone()
    } else {
        raw_to
    };

    let content = parse_maybe_json(item.get("content").unwrap_or(&Value::Null));
    let r_icon = content["rIcon"]
        .as_str()
        .or_else(|| item["rIcon"].as_str())
        .unwrap_or_default()
        .to_string();
    let r_type = json_i64(&content["rType"])
        .or_else(|| json_i64(&item["rType"]))
        .unwrap_or(0);
    let is_removal = force_remove || r_type == -1 || r_icon.is_empty();

    let r_msgs = content.get("rMsg").and_then(|v| v.as_array());
    if let Some(arr) = r_msgs {
        for rm in arr {
            let msg_id = {
                let g = json_id_str(&rm["gMsgID"]);
                if !g.is_empty() {
                    g
                } else {
                    json_id_str(&rm["cMsgID"])
                }
            };
            if msg_id.is_empty() {
                continue;
            }
            if is_removal {
                let _ = tx.send(RealtimeEvent::ReactionRemoved {
                    conv_id: conv_id.clone(),
                    msg_id,
                    user_id: from_uid.clone(),
                    icon: r_icon.clone(),
                });
            } else {
                let _ = tx.send(RealtimeEvent::ReactionUpdate {
                    conv_id: conv_id.clone(),
                    reaction: Reaction {
                        msg_id,
                        user_id: from_uid.clone(),
                        icon: r_icon.clone(),
                        count: 1,
                    },
                });
            }
        }
    } else {
        let msg_id = {
            let g = json_id_str(&content["gMsgID"]);
            if !g.is_empty() {
                g
            } else {
                json_id_str(&item["msgId"])
            }
        };
        if !msg_id.is_empty() {
            if is_removal {
                let _ = tx.send(RealtimeEvent::ReactionRemoved {
                    conv_id,
                    msg_id,
                    user_id: from_uid,
                    icon: r_icon,
                });
            } else {
                let _ = tx.send(RealtimeEvent::ReactionUpdate {
                    conv_id,
                    reaction: Reaction {
                        msg_id,
                        user_id: from_uid,
                        icon: r_icon,
                        count: 1,
                    },
                });
            }
        }
    }
}

fn dispatch_controls(
    data: &Value,
    my_uid: Option<&str>,
    tx: &mpsc::UnboundedSender<RealtimeEvent>,
) {
    let mut handled_ctrl = false;
    if let Some(controls) = data.get("controls").and_then(|v| v.as_array()) {
        handled_ctrl = true;
        for ctrl in controls {
            emit_control_item(ctrl, tx);
        }
    }
    if !handled_ctrl && data.get("act_type").is_some() {
        emit_control_item(data, tx);
    }

    // Control responses can also bundle reacts, reactGroups, or clearUnreads
    if data.get("reacts").is_some() || data.get("reactGroups").is_some() {
        dispatch_reactions(data, false, my_uid, tx);
    }
    if data.get("clearUnreads").is_some() {
        dispatch_clear_unreads(data, false, tx);
    }
}

fn emit_control_item(ctrl: &Value, tx: &mpsc::UnboundedSender<RealtimeEvent>) {
    let control_id = json_id_str(&ctrl["controlId"]);
    let content = parse_maybe_json(ctrl.get("content").unwrap_or(&Value::Null));
    let act_type = content["act_type"]
        .as_str()
        .or_else(|| ctrl["act_type"].as_str())
        .unwrap_or_default()
        .to_string();
    let act = content["act"]
        .as_str()
        .or_else(|| ctrl["act"].as_str())
        .unwrap_or_default()
        .to_string();
    let raw_payload = content
        .get("data")
        .or_else(|| ctrl.get("data"))
        .unwrap_or(&Value::Null);
    let parsed_data = parse_maybe_json(raw_payload);

    if act_type == "voip" {
        let call_id = {
            let c = json_id_str(&parsed_data["callId"]);
            if !c.is_empty() {
                c
            } else {
                json_id_str(&parsed_data["call_id"])
            }
        };
        let from_uid = {
            let f = json_id_str(&parsed_data["fromUid"]);
            if !f.is_empty() {
                f
            } else {
                json_id_str(&parsed_data["callerId"])
            }
        };
        let _ = tx.send(RealtimeEvent::CallSignal {
            call_id,
            from_uid,
            action: if act.is_empty() { "voip".into() } else { act },
            payload: parsed_data,
        });
    } else {
        let _ = tx.send(RealtimeEvent::ControlEvent {
            control_id,
            act_type,
            act,
            data: parsed_data,
        });
    }
}

/// Resolve `(conv_id, from_uid, is_outgoing)` matching Zalo PC 26.11.12 rules:
/// - 1:1 Cloud self-message (`uidFrom == "0"` & `idTo` is `"0"`/empty/`my_uid`/`send2me_id`) -> `is_outgoing = true`, `conv_id = send2me_id.unwrap_or("cloud_of_me")`
/// - 1:1 Outgoing multi-device sync (`uidFrom == "0"` or `uidFrom == my_uid`) -> `is_outgoing = true`, `conv_id = idTo`
/// - 1:1 Incoming peer message -> `is_outgoing = false`, `conv_id = uidFrom` (NEVER `idTo` which is our own UID)
/// - Group message -> `conv_id = g{idTo/grid/groupId}`, `is_outgoing = uidFrom == "0" || uidFrom == my_uid`
fn resolve_message_routing(
    v: &Value,
    is_group: bool,
    my_uid: Option<&str>,
    send2me_id: Option<&str>,
) -> (String, String, bool) {
    let from_uid = {
        let a = json_id_str(&v["uidFrom"]);
        if !a.is_empty() {
            a
        } else {
            let b = json_id_str(&v["fromUid"]);
            if !b.is_empty() {
                b
            } else {
                "unknown".to_string()
            }
        }
    };
    let to_uid = [
        json_id_str(&v["idTo"]),
        json_id_str(&v["grid"]),
        json_id_str(&v["groupId"]),
        json_id_str(&v["toUid"]),
    ]
    .into_iter()
    .find(|s| !s.is_empty())
    .unwrap_or_default();

    let from_is_self = from_uid == "0" || my_uid.is_some_and(|me| from_uid == me);

    if is_group {
        let conv_id = prefix_group_id(if to_uid.is_empty() { &from_uid } else { &to_uid });
        return (conv_id, from_uid, from_is_self);
    }

    let to_is_self_or_zero = to_uid.is_empty()
        || to_uid == "0"
        || my_uid.is_some_and(|me| to_uid == me)
        || send2me_id.is_some_and(|s2m| to_uid == s2m);

    if from_is_self && to_is_self_or_zero {
        let conv_id = send2me_id.unwrap_or("cloud_of_me").to_string();
        (conv_id, from_uid, true)
    } else if from_is_self {
        (to_uid, from_uid, true)
    } else {
        (from_uid.clone(), from_uid, false)
    }
}

pub fn parse_quote(v: &Value) -> Option<QuoteRef> {
    let q = v.get("quote").map(parse_maybe_json)?;
    if !q.is_object() {
        return None;
    }
    let msg_id = [
        json_id_str(&q["globalMsgId"]),
        json_id_str(&q["msgId"]),
        json_id_str(&q["qmsgId"]),
    ]
    .into_iter()
    .find(|s| !s.is_empty())
    .unwrap_or_default();
    let cli_msg_id = [
        json_id_str(&q["cliMsgId"]),
        json_id_str(&q["qmsgCliId"]),
    ]
    .into_iter()
    .find(|s| !s.is_empty())
    .unwrap_or_default();
    if msg_id.is_empty() && cli_msg_id.is_empty() {
        return None;
    }
    let from_uid = [
        json_id_str(&q["ownerId"]),
        json_id_str(&q["fromUid"]),
        json_id_str(&q["qmsgOwner"]),
    ]
    .into_iter()
    .find(|s| !s.is_empty())
    .unwrap_or_default();
    let sender_name = q["fromD"]
        .as_str()
        .or_else(|| q["senderName"].as_str())
        .or_else(|| q["dName"].as_str())
        .unwrap_or_default()
        .to_string();
    let preview = q["msg"]
        .as_str()
        .or_else(|| q["preview"].as_str())
        .or_else(|| q["qmsg"].as_str())
        .unwrap_or_default()
        .to_string();
    let mt = q
        .get("cliMsgType")
        .or_else(|| q.get("msgType"))
        .map(msg_type::from_json_value)
        .unwrap_or(msg_type::TEXT);
    let ts_ms = json_i64(&q["ts"]).unwrap_or(0);

    Some(QuoteRef {
        msg_id,
        cli_msg_id,
        from_uid,
        sender_name,
        preview,
        msg_type: mt,
        ts_ms,
    })
}

pub fn parse_mentions(v: &Value) -> Vec<Mention> {
    let raw = match v.get("mentions").or_else(|| v.get("mentionInfo")) {
        Some(x) => parse_maybe_json(x),
        None => return Vec::new(),
    };
    let Some(arr) = raw.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|m| {
            let uid = json_id_str(&m["uid"]);
            if uid.is_empty() {
                return None;
            }
            Some(Mention {
                uid,
                pos: json_i64(&m["pos"]).unwrap_or(0).max(0) as usize,
                len: json_i64(&m["len"]).unwrap_or(0).max(0) as usize,
                display_name: m["dName"]
                    .as_str()
                    .or_else(|| m["displayName"].as_str())
                    .unwrap_or_default()
                    .to_string(),
            })
        })
        .collect()
}

pub fn parse_structured_content(
    mt: i32,
    raw_content: Option<&Value>,
    conv_id: &str,
    msg_id: &str,
    from_uid: &str,
    sender_name: &str,
    ts: i64,
) -> (String, Option<Attachment>, Option<Poll>, Option<String>) {
    let Some(raw) = raw_content else {
        return (String::new(), None, None, None);
    };

    if mt == msg_type::TEXT {
        let text = match raw {
            Value::String(s) => s.clone(),
            other => other
                .get("title")
                .and_then(|t| t.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| other.to_string()),
        };
        return (text, None, None, None);
    }

    let obj = parse_maybe_json(raw);
    if !obj.is_object() {
        let text = match raw {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        return (text, None, None, None);
    }

    let params = obj
        .get("params")
        .map(parse_maybe_json)
        .unwrap_or(Value::Null);
    fn non_empty(v: &Value) -> Option<&str> {
        v.as_str().filter(|s| !s.is_empty())
    }
    let href = non_empty(&obj["href"])
        .or_else(|| non_empty(&obj["normalUrl"]))
        .or_else(|| non_empty(&obj["hdUrl"]))
        .or_else(|| non_empty(&obj["oriUrl"]))
        .or_else(|| non_empty(&params["hd"]))
        .or_else(|| non_empty(&params["rawUrl"]))
        .or_else(|| non_empty(&params["href"]))
        .map(|s| s.to_string());
    let thumb = non_empty(&obj["thumb"])
        .or_else(|| non_empty(&obj["thumbUrl"]))
        .or_else(|| non_empty(&params["thumb"]))
        .or_else(|| non_empty(&params["thumbUrl"]))
        .map(|s| s.to_string());
    let title = obj["title"].as_str().unwrap_or_default().to_string();
    let desc = obj["description"].as_str().unwrap_or_default().to_string();

    let width = json_i64(&params["width"])
        .or_else(|| json_i64(&obj["width"]))
        .map(|n| n.max(0) as u32);
    let height = json_i64(&params["height"])
        .or_else(|| json_i64(&obj["height"]))
        .map(|n| n.max(0) as u32);
    let size_bytes = json_i64(&params["fileSize"])
        .or_else(|| json_i64(&params["size"]))
        .or_else(|| json_i64(&obj["fileSize"]))
        .unwrap_or(0)
        .max(0) as u64;
    let duration_secs = json_i64(&params["duration"])
        .or_else(|| json_i64(&obj["duration"]))
        .map(|d| {
            // Zalo often encodes duration in milliseconds when > 1000
            if d > 1000 { (d / 1000) as u32 } else { d.max(0) as u32 }
        });

    match mt {
        msg_type::PHOTO
        | msg_type::PHOTO_2
        | msg_type::PHOTO_GROUP
        | msg_type::GIF
        | msg_type::DOODLE => {
            let mime = if mt == msg_type::GIF {
                "image/gif"
            } else {
                "image/jpeg"
            };
            let att = Attachment {
                id: msg_id.to_string(),
                name: if title.is_empty() {
                    format!("photo_{msg_id}.jpg")
                } else {
                    title.clone()
                },
                mime_type: mime.to_string(),
                size_bytes,
                url: href,
                thumb_url: thumb,
                local_path: None,
                width,
                height,
                duration_secs: None,
                ocr_text: None,
                transfer_progress: None,
            };
            let label = if !title.is_empty() {
                title
            } else if !desc.is_empty() {
                desc
            } else {
                "[Hình ảnh]".to_string()
            };
            (label, Some(att), None, None)
        }
        msg_type::VIDEO => {
            let att = Attachment {
                id: msg_id.to_string(),
                name: if title.is_empty() {
                    format!("video_{msg_id}.mp4")
                } else {
                    title.clone()
                },
                mime_type: "video/mp4".to_string(),
                size_bytes,
                url: href,
                thumb_url: thumb,
                local_path: None,
                width,
                height,
                duration_secs,
                ocr_text: None,
                transfer_progress: None,
            };
            let label = if !title.is_empty() {
                title
            } else {
                "[Video]".to_string()
            };
            (label, Some(att), None, None)
        }
        msg_type::FILE => {
            let att = Attachment {
                id: msg_id.to_string(),
                name: if title.is_empty() {
                    params["fileName"]
                        .as_str()
                        .unwrap_or("attachment.bin")
                        .to_string()
                } else {
                    title.clone()
                },
                mime_type: "application/octet-stream".to_string(),
                size_bytes,
                url: href,
                thumb_url: thumb,
                local_path: None,
                width: None,
                height: None,
                duration_secs: None,
                ocr_text: None,
                transfer_progress: None,
            };
            let label = if !att.name.is_empty() {
                att.name.clone()
            } else {
                "[Tệp đính kèm]".to_string()
            };
            (label, Some(att), None, None)
        }
        msg_type::VOICE => {
            let att = Attachment {
                id: msg_id.to_string(),
                name: format!("voice_{msg_id}.aac"),
                mime_type: "audio/aac".to_string(),
                size_bytes,
                url: href,
                thumb_url: None,
                local_path: None,
                width: None,
                height: None,
                duration_secs,
                ocr_text: None,
                transfer_progress: None,
            };
            ("[Tin nhắn thoại]".to_string(), Some(att), None, None)
        }
        msg_type::STICKER
        | msg_type::STICKER_2
        | msg_type::AI_STICKER
        | msg_type::FSS_STICKER
        | msg_type::NATIVE_STICKER
        | msg_type::PHOTO_STICKER => {
            let sid = [
                json_id_str(&obj["id"]),
                json_id_str(&obj["stickerId"]),
                json_id_str(&params["id"]),
            ]
            .into_iter()
            .find(|s| !s.is_empty());
            ("[Sticker]".to_string(), None, None, sid)
        }
        msg_type::POLL => {
            let poll_id = [
                json_id_str(&obj["poll_id"]),
                json_id_str(&obj["id"]),
                json_id_str(&params["poll_id"]),
                msg_id.to_string(),
            ]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or_else(|| msg_id.to_string());
            let question = obj["question"]
                .as_str()
                .or_else(|| params["question"].as_str())
                .or_else(|| obj["title"].as_str())
                .unwrap_or("Bình chọn")
                .to_string();
            let raw_opts = obj
                .get("options")
                .or_else(|| params.get("options"))
                .and_then(|v| v.as_array());
            let options = raw_opts
                .map(|arr| {
                    arr.iter()
                        .enumerate()
                        .map(|(idx, o)| {
                            if let Some(s) = o.as_str() {
                                PollOption {
                                    id: idx.to_string(),
                                    text: s.to_string(),
                                    voter_ids: Vec::new(),
                                }
                            } else {
                                let oid = {
                                    let id = json_id_str(&o["option_id"]);
                                    if !id.is_empty() {
                                        id
                                    } else {
                                        let id2 = json_id_str(&o["id"]);
                                        if !id2.is_empty() { id2 } else { idx.to_string() }
                                    }
                                };
                                let text = o["content"]
                                    .as_str()
                                    .or_else(|| o["text"].as_str())
                                    .unwrap_or_default()
                                    .to_string();
                                let voter_ids = o
                                    .get("voters")
                                    .and_then(|v| v.as_array())
                                    .map(|va| va.iter().map(json_id_str).filter(|s| !s.is_empty()).collect())
                                    .unwrap_or_default();
                                PollOption {
                                    id: oid,
                                    text,
                                    voter_ids,
                                }
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            let poll = Poll {
                id: poll_id,
                conv_id: conv_id.to_string(),
                question: question.clone(),
                creator_id: from_uid.to_string(),
                creator_name: sender_name.to_string(),
                options,
                allow_multi_choice: obj["allow_multi_choices"]
                    .as_bool()
                    .or_else(|| params["allow_multi_choices"].as_bool())
                    .unwrap_or(false),
                anonymous: obj["is_anonymous"]
                    .as_bool()
                    .or_else(|| params["is_anonymous"].as_bool())
                    .unwrap_or(false),
                closed: obj["closed"]
                    .as_bool()
                    .or_else(|| params["closed"].as_bool())
                    .unwrap_or(false),
                created_ms: ts,
                expire_ms: json_i64(&obj["expired_time"]).or_else(|| json_i64(&params["expired_time"])),
            };
            (question, None, Some(poll), None)
        }
        msg_type::LINK_CLIENT => {
            let link_url = href.clone().unwrap_or_default();
            let att = if !link_url.is_empty() {
                Some(Attachment {
                    id: msg_id.to_string(),
                    name: if !title.is_empty() {
                        title.clone()
                    } else {
                        link_url.clone()
                    },
                    mime_type: "text/uri-list".to_string(),
                    size_bytes: 0,
                    url: Some(link_url.clone()),
                    thumb_url: thumb,
                    local_path: None,
                    width: None,
                    height: None,
                    duration_secs: None,
                    ocr_text: None,
                    transfer_progress: None,
                })
            } else {
                None
            };
            let display = match (title.is_empty(), link_url.is_empty()) {
                (false, false) => format!("{title}\n{link_url}"),
                (false, true) => title,
                (true, false) => link_url,
                (true, true) => obj.to_string(),
            };
            (display, att, None, None)
        }
        _ => {
            let text = if !title.is_empty() {
                title
            } else if !desc.is_empty() {
                desc
            } else {
                obj.to_string()
            };
            (text, None, None, None)
        }
    }
}

pub(crate) fn parse_push_message(
    v: &Value,
    is_group: bool,
    my_uid: Option<&str>,
    send2me_id: Option<&str>,
) -> Option<Message> {
    let msg_id = json_id_str(&v["msgId"]);
    if msg_id.is_empty() {
        return None;
    }

    let (conv_id, from_uid, is_outgoing) = resolve_message_routing(v, is_group, my_uid, send2me_id);
    let sender_name = v["dName"]
        .as_str()
        .or_else(|| v["senderName"].as_str())
        .unwrap_or("Zalo User")
        .to_string();
    let mt = msg_type::from_json_value(&v["msgType"]);
    let ts = json_i64(&v["ts"]).unwrap_or_else(|| Utc::now().timestamp_millis());

    let (content, attachment, poll, sticker_id) = parse_structured_content(
        mt,
        v.get("content"),
        &conv_id,
        &msg_id,
        &from_uid,
        &sender_name,
        ts,
    );
    let quote = parse_quote(v);
    let mentions = parse_mentions(v);

    Some(Message {
        msg_id,
        cli_msg_id: json_id_str(&v["cliMsgId"]),
        conv_id,
        from_uid,
        sender_name,
        msg_type: mt,
        content,
        timestamp_ms: ts,
        status: msg_type::STATUS_DELIVERED,
        is_outgoing,
        is_recalled: false,
        is_starred: false,
        is_pinned: false,
        e2ee_status: json_i64(&v["e2eeStatus"]).unwrap_or(0) as i32,
        quote,
        mentions,
        reactions: vec![],
        attachment,
        poll,
        sticker_id,
        ttl_secs: json_i64(&v["ttl"]).unwrap_or(0),
    })
}
