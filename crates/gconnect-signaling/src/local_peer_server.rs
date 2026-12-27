use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, mpsc, watch};
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use url::Url;

use crate::config::SignalingConfig;
use crate::peerjs_client::PeerJsMessage;

type PeerRegistry = Arc<Mutex<HashMap<String, mpsc::UnboundedSender<String>>>>;

/// Wire-compatible local PeerJS signaling server for automated tests, local LAN testing,
/// and signaling-outage simulations. Compatible with both `PeerJsClient` and browser `peerjs` 1.5.5.
pub struct LocalPeerServer {
    addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    peers: PeerRegistry,
}

impl LocalPeerServer {
    pub async fn start(bind_addr: &str) -> anyhow::Result<Self> {
        let listener = TcpListener::bind(bind_addr).await?;
        let addr = listener.local_addr()?;
        let peers: PeerRegistry = Arc::new(Mutex::new(HashMap::new()));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let peers_bg = Arc::clone(&peers);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            // Drop all peer channels to simulate immediate signaling outage.
                            peers_bg.lock().await.clear();
                            break;
                        }
                    }
                    accept = listener.accept() => {
                        match accept {
                            Ok((stream, _)) => {
                                let peers_conn = Arc::clone(&peers_bg);
                                let mut conn_shutdown = shutdown_rx.clone();
                                tokio::spawn(async move {
                                    let mut peer_id: Option<String> = None;
                                    let ws_res = accept_hdr_async(stream, |req: &Request, resp: Response| {
                                        let uri = req.uri().to_string();
                                        if let Ok(parsed) = Url::parse(&format!("http://localhost{uri}")) {
                                            for (k, v) in parsed.query_pairs() {
                                                if k == "id" {
                                                    peer_id = Some(v.into_owned());
                                                }
                                            }
                                        }
                                        Ok(resp)
                                    }).await;

                                    let Ok(ws) = ws_res else { return };
                                    let Some(id) = peer_id else { return };

                                    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
                                    {
                                        let mut reg = peers_conn.lock().await;
                                        if reg.contains_key(&id) {
                                            let (mut w, _) = ws.split();
                                            let _ = w.send(Message::Text(r#"{"type":"ID-TAKEN"}"#.into())).await;
                                            let _ = w.close().await;
                                            return;
                                        }
                                        reg.insert(id.clone(), tx);
                                    }

                                    let (mut ws_write, mut ws_read) = ws.split();
                                    let _ = ws_write.send(Message::Text(r#"{"type":"OPEN"}"#.into())).await;

                                    loop {
                                        tokio::select! {
                                            _ = conn_shutdown.changed() => {
                                                if *conn_shutdown.borrow() {
                                                    let _ = ws_write.close().await;
                                                    break;
                                                }
                                            }
                                            Some(outbound) = rx.recv() => {
                                                if ws_write.send(Message::Text(outbound.into())).await.is_err() {
                                                    break;
                                                }
                                            }
                                            inbound = ws_read.next() => {
                                                match inbound {
                                                    Some(Ok(Message::Text(txt))) => {
                                                        if let Ok(mut msg) = serde_json::from_str::<PeerJsMessage>(&txt) {
                                                            if msg.msg_type == "HEARTBEAT" {
                                                                continue;
                                                            }
                                                            msg.src = Some(id.clone());
                                                            if let Some(dst) = msg.dst.clone() {
                                                                let target_tx = peers_conn.lock().await.get(&dst).cloned();
                                                                if let Some(t) = target_tx {
                                                                    if let Ok(serialized) = serde_json::to_string(&msg) {
                                                                        let _ = t.send(serialized);
                                                                    }
                                                                } else {
                                                                    let expire = serde_json::json!({
                                                                        "type": "EXPIRE",
                                                                        "src": dst,
                                                                        "dst": id,
                                                                    });
                                                                    let _ = ws_write.send(Message::Text(expire.to_string().into())).await;
                                                                }
                                                            }
                                                        }
                                                    }
                                                    Some(Ok(Message::Ping(d))) => {
                                                        let _ = ws_write.send(Message::Pong(d)).await;
                                                    }
                                                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                                                    _ => {}
                                                }
                                            }
                                        }
                                    }

                                    peers_conn.lock().await.remove(&id);
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(Self {
            addr,
            shutdown_tx,
            peers,
        })
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn signaling_config(&self) -> SignalingConfig {
        SignalingConfig::local(self.addr.port())
    }

    pub async fn registered_peers(&self) -> Vec<String> {
        self.peers.lock().await.keys().cloned().collect()
    }

    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for LocalPeerServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}
