use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::config::SignalingConfig;

/// Wire-compatible PeerJS 1.5.x signaling message envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerJsMessage {
    #[serde(rename = "type")]
    pub msg_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
}

#[derive(Debug, Clone)]
pub enum PeerJsEvent {
    Registered { peer_id: String },
    SignalingState { connected: bool },
    Message(PeerJsMessage),
    PeerUnavailable { peer_id: String },
    FatalError(String),
}

pub struct PeerJsClient {
    peer_id: String,
    outbound_tx: mpsc::UnboundedSender<PeerJsMessage>,
    shutdown_tx: watch::Sender<bool>,
}

impl PeerJsClient {
    /// Connects to a PeerJS signaling server with bounded exponential backoff reconnection.
    /// Signaling outages notify listeners via `SignalingState { connected: false }` without
    /// terminating already-established WebRTC peer connections.
    pub fn start(
        config: SignalingConfig,
        peer_id: impl Into<String>,
    ) -> (Self, mpsc::UnboundedReceiver<PeerJsEvent>) {
        let peer_id = peer_id.into();
        let token = Uuid::new_v4().simple().to_string();
        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<PeerJsMessage>();
        let (event_tx, event_rx) = mpsc::unbounded_channel::<PeerJsEvent>();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let peer_id_clone = peer_id.clone();
        tokio::spawn(async move {
            let mut backoff_ms = 250u64;
            let max_backoff_ms = 15_000u64;

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let url = config.websocket_url(&peer_id_clone, &token);
                debug!(%url, "connecting to PeerJS signaling");

                match connect_async(&url).await {
                    Ok((ws_stream, _)) => {
                        backoff_ms = 250;
                        let (mut ws_write, mut ws_read) = ws_stream.split();
                        let mut heartbeat = tokio::time::interval(Duration::from_secs(20));
                        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                        let mut registered_here = false;

                        loop {
                            tokio::select! {
                                _ = shutdown_rx.changed() => {
                                    if *shutdown_rx.borrow() {
                                        let _ = ws_write.close().await;
                                        return;
                                    }
                                }
                                _ = heartbeat.tick() => {
                                    if registered_here {
                                        let hb = serde_json::json!({ "type": "HEARTBEAT" }).to_string();
                                        if ws_write.send(Message::Text(hb.into())).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                                maybe_out = outbound_rx.recv() => {
                                    match maybe_out {
                                        Some(msg) => {
                                            if let Ok(text) = serde_json::to_string(&msg) {
                                                if ws_write.send(Message::Text(text.into())).await.is_err() {
                                                    break;
                                                }
                                            }
                                        }
                                        None => {
                                            let _ = ws_write.close().await;
                                            return;
                                        }
                                    }
                                }
                                maybe_in = ws_read.next() => {
                                    match maybe_in {
                                        Some(Ok(Message::Text(txt))) => {
                                            match serde_json::from_str::<PeerJsMessage>(&txt) {
                                                Ok(msg) => {
                                                    match msg.msg_type.as_str() {
                                                        "OPEN" => {
                                                            registered_here = true;
                                                            let _ = event_tx.send(PeerJsEvent::SignalingState { connected: true });
                                                            let _ = event_tx.send(PeerJsEvent::Registered { peer_id: peer_id_clone.clone() });
                                                        }
                                                        "HEARTBEAT" => {}
                                                        "EXPIRE" => {
                                                            if let Some(src) = msg.src.clone() {
                                                                let _ = event_tx.send(PeerJsEvent::PeerUnavailable { peer_id: src });
                                                            }
                                                            let _ = event_tx.send(PeerJsEvent::Message(msg));
                                                        }
                                                        "ID-TAKEN" | "INVALID-KEY" => {
                                                            let _ = event_tx.send(PeerJsEvent::FatalError(msg.msg_type.clone()));
                                                            return;
                                                        }
                                                        "ERROR" => {
                                                            let err_msg = msg
                                                                .payload
                                                                .as_ref()
                                                                .and_then(|p| p.get("msg"))
                                                                .and_then(|m| m.as_str())
                                                                .unwrap_or("signaling error")
                                                                .to_string();
                                                            if err_msg.contains("Could not connect to peer") {
                                                                let target = err_msg
                                                                    .split_whitespace()
                                                                    .last()
                                                                    .unwrap_or("")
                                                                    .to_string();
                                                                let _ = event_tx.send(PeerJsEvent::PeerUnavailable { peer_id: target });
                                                            } else {
                                                                let _ = event_tx.send(PeerJsEvent::Message(msg));
                                                            }
                                                        }
                                                        _ => {
                                                            let _ = event_tx.send(PeerJsEvent::Message(msg));
                                                        }
                                                    }
                                                }
                                                Err(e) => {
                                                    warn!(error = %e, "ignoring malformed PeerJS signaling frame");
                                                }
                                            }
                                        }
                                        Some(Ok(Message::Ping(data))) => {
                                            let _ = ws_write.send(Message::Pong(data)).await;
                                        }
                                        Some(Ok(Message::Close(_))) | None => break,
                                        Some(Err(_)) => break,
                                        _ => {}
                                    }
                                }
                            }
                        }

                        if registered_here {
                            let _ = event_tx.send(PeerJsEvent::SignalingState { connected: false });
                        }
                    }
                    Err(e) => {
                        debug!(error = %e, backoff_ms, "PeerJS signaling connection failed; backing off");
                        let _ = event_tx.send(PeerJsEvent::SignalingState { connected: false });
                    }
                }

                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
                backoff_ms = (backoff_ms * 2).min(max_backoff_ms);
            }
        });

        (
            Self {
                peer_id,
                outbound_tx,
                shutdown_tx,
            },
            event_rx,
        )
    }

    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    pub fn send(&self, msg: PeerJsMessage) -> bool {
        self.outbound_tx.send(msg).is_ok()
    }

    pub fn send_offer(
        &self,
        dst: &str,
        connection_id: &str,
        label: &str,
        sdp: &str,
        metadata: Value,
    ) -> bool {
        self.send(PeerJsMessage {
            msg_type: "OFFER".to_string(),
            src: Some(self.peer_id.clone()),
            dst: Some(dst.to_string()),
            payload: Some(serde_json::json!({
                "sdp": { "type": "offer", "sdp": sdp },
                "type": "data",
                "connectionId": connection_id,
                "metadata": metadata,
                "label": label,
                "serialization": "json",
                "reliable": true,
            })),
        })
    }

    pub fn send_answer(&self, dst: &str, connection_id: &str, sdp: &str) -> bool {
        self.send(PeerJsMessage {
            msg_type: "ANSWER".to_string(),
            src: Some(self.peer_id.clone()),
            dst: Some(dst.to_string()),
            payload: Some(serde_json::json!({
                "sdp": { "type": "answer", "sdp": sdp },
                "type": "data",
                "connectionId": connection_id,
                "browser": "g-connect",
            })),
        })
    }

    pub fn send_candidate(
        &self,
        dst: &str,
        connection_id: &str,
        candidate: &str,
        sdp_mid: Option<&str>,
        sdp_mline_index: Option<u16>,
    ) -> bool {
        self.send(PeerJsMessage {
            msg_type: "CANDIDATE".to_string(),
            src: Some(self.peer_id.clone()),
            dst: Some(dst.to_string()),
            payload: Some(serde_json::json!({
                "candidate": {
                    "candidate": candidate,
                    "sdpMid": sdp_mid,
                    "sdpMLineIndex": sdp_mline_index,
                },
                "type": "data",
                "connectionId": connection_id,
            })),
        })
    }

    pub fn close(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for PeerJsClient {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}
