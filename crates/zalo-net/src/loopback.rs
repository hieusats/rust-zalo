//! Authentic Zalo binary WebSocket loopback server for end-to-end encrypted realtime tests.
//! Speaks the exact Zalo binary 4-byte LE header, AUTHEN `cipherKey` announcement,
//! AES-GCM-16B-IV + 16B-AAD + zlib encrypted frames, PING/PONG, and PUSH_MSG_1_1.

use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio::net::TcpListener;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message as WsMsg;

use zalo_protocol::constants::{encrypt_type, signal_cmd};
use zalo_protocol::frame::WireFrame;

pub async fn start_loopback_zalo_ws() -> Result<(String, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let ws_url = format!("ws://{addr}/ws");
    let cipher_key_b64 = B64.encode([0x5Au8; 32]);

    let handle = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            if let Ok(mut ws) = accept_async(stream).await {
                // 1. Send AUTHEN frame announcing cipherKey with AES-GCM + zlib payload
                if let Ok(auth) = WireFrame::encode_server_frame(
                    signal_cmd::AUTHEN,
                    1,
                    &json!({ "uid": "loopback_uid_99", "status": "ok" }),
                    encrypt_type::AES_GCM_ZLIB,
                    Some(&cipher_key_b64),
                    Some(&cipher_key_b64),
                ) {
                    let _ = ws.send(WsMsg::Binary(auth.into())).await;
                }

                // 2. Push an encrypted 1:1 Vietnamese message (AES-GCM + zlib)
                if let Ok(push) = WireFrame::encode_server_frame(
                    signal_cmd::PUSH_MSG_1_1,
                    1,
                    &json!({
                        "msgs": [{
                            "msgId": "ws_live_001",
                            "cliMsgId": "cli_001",
                            "uidFrom": "friend_minh",
                            "idTo": "0",
                            "dName": "Nguyễn Minh",
                            "msgType": 1,
                            "content": "Tin nhắn WebSocket AES-GCM + Zlib hoạt động siêu mượt!",
                            "ts": 1733600000000i64
                        }]
                    }),
                    encrypt_type::AES_GCM_ZLIB,
                    Some(&cipher_key_b64),
                    None,
                ) {
                    let _ = ws.send(WsMsg::Binary(push.into())).await;
                }

                // 3. Respond to PING frames with PONG
                while let Some(Ok(msg)) = ws.next().await {
                    if let WsMsg::Binary(bytes) = msg {
                        if let Ok(f) = WireFrame::decode_raw(&bytes) {
                            if f.cmd as i32 == signal_cmd::PING {
                                let pong = WireFrame::with_sub_cmd(signal_cmd::PING, 1, f.data).encode();
                                let _ = ws.send(WsMsg::Binary(pong.into())).await;
                            }
                        }
                    }
                }
            }
        }
    });

    Ok((ws_url, handle))
}
