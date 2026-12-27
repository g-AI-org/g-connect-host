use gconnect_host_core::{HostSessionEngine, SessionContext, SessionEffect};
use gconnect_protocol::{Envelope, MAX_CONTROL_FRAME_BYTES};
use gconnect_signaling::{
    PeerJsClient, PeerJsEvent, SignalingConfig, WebRtcEndpointConfig,
    extract_sdp_dtls_fingerprint,
};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{Mutex, Notify, watch};
use tracing::{debug, info, warn};
use webrtc::api::APIBuilder;
use webrtc::data_channel::RTCDataChannel;
use webrtc::ice_transport::ice_candidate::RTCIceCandidateInit;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;

#[derive(Debug, Clone)]
pub struct HostRuntimeConfig {
    pub signaling: SignalingConfig,
    pub webrtc: WebRtcEndpointConfig,
    pub peer_id: String,
}

struct ActivePeerConn {
    pc: Arc<RTCPeerConnection>,
    client_id: Arc<Mutex<Option<String>>>,
}

pub struct HostDaemonHandle {
    pub peer_id: String,
    pub engine: Arc<HostSessionEngine>,
    registered: Arc<Notify>,
    is_registered: Arc<std::sync::atomic::AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
}

impl HostDaemonHandle {
    pub async fn wait_registered(&self, timeout: std::time::Duration) -> bool {
        if self.is_registered.load(std::sync::atomic::Ordering::SeqCst) {
            return true;
        }
        tokio::time::timeout(timeout, self.registered.notified())
            .await
            .is_ok()
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for HostDaemonHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Runs the lightweight resident host signaling & WebRTC DataChannel loop.
/// When no viewer is connected, only the PeerJS WebSocket and idle task sit in memory.
pub fn start_host_runtime(
    engine: Arc<HostSessionEngine>,
    config: HostRuntimeConfig,
) -> HostDaemonHandle {
    let peer_id = config.peer_id.clone();
    let (sig_client, mut sig_events) = PeerJsClient::start(config.signaling.clone(), peer_id.clone());
    let sig_client = Arc::new(sig_client);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let registered = Arc::new(Notify::new());
    let is_registered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let active_conns: Arc<Mutex<HashMap<String, ActivePeerConn>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let engine_bg = Arc::clone(&engine);
    let reg_bg = Arc::clone(&registered);
    let is_reg_bg = Arc::clone(&is_registered);
    let conns_bg = Arc::clone(&active_conns);

    tokio::spawn(async move {
        let api = Arc::new(APIBuilder::new().build());

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        sig_client.close();
                        let conns: Vec<ActivePeerConn> = conns_bg.lock().await.drain().map(|(_, v)| v).collect();
                        for c in conns {
                            let _ = c.pc.close().await;
                        }
                        break;
                    }
                }
                ev = sig_events.recv() => {
                    let Some(ev) = ev else { break };
                    match ev {
                        PeerJsEvent::Registered { peer_id } => {
                            info!(%peer_id, "host registered with PeerJS signaling");
                            is_reg_bg.store(true, std::sync::atomic::Ordering::SeqCst);
                            reg_bg.notify_waiters();
                        }
                        PeerJsEvent::SignalingState { connected } => {
                            debug!(connected, "host signaling state changed");
                        }
                        PeerJsEvent::FatalError(err) => {
                            warn!(%err, "fatal PeerJS signaling error");
                            break;
                        }
                        PeerJsEvent::PeerUnavailable { .. } => {}
                        PeerJsEvent::Message(msg) => {
                            match msg.msg_type.as_str() {
                                "OFFER" => {
                                    let Some(src) = msg.src.clone() else { continue };
                                    let Some(payload) = msg.payload.clone() else { continue };
                                    let conn_id = payload
                                        .get("connectionId")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("dc_default")
                                        .to_string();
                                    let Some(offer_sdp) = payload
                                        .get("sdp")
                                        .and_then(|s| s.get("sdp"))
                                        .and_then(|v| v.as_str())
                                        .map(ToString::to_string)
                                    else {
                                        continue;
                                    };
                                    let Some(remote_dtls_fp) = extract_sdp_dtls_fingerprint(&offer_sdp) else {
                                        warn!("rejecting WebRTC offer without SHA-256 DTLS fingerprint");
                                        continue;
                                    };

                                    let pc = match api.new_peer_connection(config.webrtc.to_rtc_configuration()).await {
                                        Ok(pc) => Arc::new(pc),
                                        Err(e) => {
                                            warn!(error = %e, "failed to create RTCPeerConnection");
                                            continue;
                                        }
                                    };

                                    // Forward ICE candidates back to caller via PeerJS signaling.
                                    let sig_ice = Arc::clone(&sig_client);
                                    let src_ice = src.clone();
                                    let cid_ice = conn_id.clone();
                                    pc.on_ice_candidate(Box::new(move |cand| {
                                        let sig_i = Arc::clone(&sig_ice);
                                        let dst_i = src_ice.clone();
                                        let cid_i = cid_ice.clone();
                                        Box::pin(async move {
                                            if let Some(c) = cand {
                                                if let Ok(json) = c.to_json() {
                                                    sig_i.send_candidate(
                                                        &dst_i,
                                                        &cid_i,
                                                        &json.candidate,
                                                        json.sdp_mid.as_deref(),
                                                        json.sdp_mline_index,
                                                    );
                                                }
                                            }
                                        })
                                    }));

                                    if pc
                                        .set_remote_description(match RTCSessionDescription::offer(offer_sdp) {
                                            Ok(d) => d,
                                            Err(_) => continue,
                                        })
                                        .await
                                        .is_err()
                                    {
                                        continue;
                                    }

                                    let answer = match pc.create_answer(None).await {
                                        Ok(a) => a,
                                        Err(_) => continue,
                                    };
                                    if pc.set_local_description(answer.clone()).await.is_err() {
                                        continue;
                                    }

                                    let Some(local_dtls_fp) = extract_sdp_dtls_fingerprint(&answer.sdp) else {
                                        continue;
                                    };

                                    let tracked_client_id = Arc::new(Mutex::new(None::<String>));
                                    let key = format!("{src}:{conn_id}");
                                    conns_bg.lock().await.insert(
                                        key.clone(),
                                        ActivePeerConn {
                                            pc: Arc::clone(&pc),
                                            client_id: Arc::clone(&tracked_client_id),
                                        },
                                    );

                                    let engine_dc = Arc::clone(&engine_bg);
                                    let conns_dc = Arc::clone(&conns_bg);
                                    let pc_dc = Arc::clone(&pc);
                                    let tracked_dc = Arc::clone(&tracked_client_id);
                                    let key_dc = key.clone();

                                    pc.on_data_channel(Box::new(move |dc: Arc<RTCDataChannel>| {
                                        let engine_c = Arc::clone(&engine_dc);
                                        let conns_c = Arc::clone(&conns_dc);
                                        let pc_c = Arc::clone(&pc_dc);
                                        let tracked_c = Arc::clone(&tracked_dc);
                                        let key_c = key_dc.clone();
                                        let local_fp = local_dtls_fp.clone();
                                        let remote_fp = remote_dtls_fp.clone();

                                        Box::pin(async move {
                                            let ctx = Arc::new(Mutex::new(SessionContext::new(local_fp, remote_fp)));
                                            let ctx_msg = Arc::clone(&ctx);
                                            let dc_send = Arc::clone(&dc);
                                            let engine_m = Arc::clone(&engine_c);
                                            let conns_m = Arc::clone(&conns_c);
                                            let pc_m = Arc::clone(&pc_c);
                                            let tracked_m = Arc::clone(&tracked_c);

                                            dc.on_message(Box::new(move |msg| {
                                                let ctx_in = Arc::clone(&ctx_msg);
                                                let dc_out = Arc::clone(&dc_send);
                                                let eng = Arc::clone(&engine_m);
                                                let conns_rev = Arc::clone(&conns_m);
                                                let pc_close = Arc::clone(&pc_m);
                                                let tracked_set = Arc::clone(&tracked_m);
                                                Box::pin(async move {
                                                    if msg.data.len() > MAX_CONTROL_FRAME_BYTES {
                                                        let _ = pc_close.close().await;
                                                        return;
                                                    }
                                                    let Ok(text) = std::str::from_utf8(&msg.data) else {
                                                        return;
                                                    };
                                                    let Ok(env) = serde_json::from_str::<Envelope>(text) else {
                                                        return;
                                                    };
                                                    let outcome = {
                                                        let mut guard = ctx_in.lock().await;
                                                        let out = eng.handle_message(&mut guard, env).await;
                                                        if let gconnect_host_core::engine::AuthState::AuthenticatedPaired { client_id, .. } = &guard.auth {
                                                            *tracked_set.lock().await = Some(client_id.clone());
                                                        }
                                                        out
                                                    };
                                                    for resp in outcome.responses {
                                                        if let Ok(raw) = serde_json::to_string(&resp) {
                                                            let _ = dc_out.send_text(raw).await;
                                                        }
                                                    }
                                                    match outcome.effect {
                                                        SessionEffect::Disconnect(_) => {
                                                            let _ = pc_close.close().await;
                                                        }
                                                        SessionEffect::RevokedClient(revoked_id) => {
                                                            // Immediately disconnect any live peer sessions belonging to the revoked client.
                                                            let mut to_close = Vec::new();
                                                            {
                                                                let map = conns_rev.lock().await;
                                                                for conn in map.values() {
                                                                    if conn.client_id.lock().await.as_deref() == Some(revoked_id.as_str()) {
                                                                        to_close.push(Arc::clone(&conn.pc));
                                                                    }
                                                                }
                                                            }
                                                            for p in to_close {
                                                                let _ = p.close().await;
                                                            }
                                                        }
                                                        _ => {}
                                                    }
                                                })
                                            }));

                                            let ctx_close = Arc::clone(&ctx);
                                            let eng_close = Arc::clone(&engine_c);
                                            let conns_close = Arc::clone(&conns_c);
                                            dc.on_close(Box::new(move || {
                                                let ctx_d = Arc::clone(&ctx_close);
                                                let eng_d = Arc::clone(&eng_close);
                                                let conns_d = Arc::clone(&conns_close);
                                                let k_d = key_c.clone();
                                                Box::pin(async move {
                                                    let mut guard = ctx_d.lock().await;
                                                    eng_d.handle_disconnect(&mut guard, "datachannel_closed").await;
                                                    conns_d.lock().await.remove(&k_d);
                                                })
                                            }));
                                        })
                                    }));

                                    sig_client.send_answer(&src, &conn_id, &answer.sdp);
                                }
                                "CANDIDATE" => {
                                    let Some(src) = msg.src.clone() else { continue };
                                    let Some(payload) = msg.payload.clone() else { continue };
                                    let conn_id = payload
                                        .get("connectionId")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("dc_default");
                                    let key = format!("{src}:{conn_id}");
                                    let pc_opt = conns_bg.lock().await.get(&key).map(|c| Arc::clone(&c.pc));
                                    if let Some(pc) = pc_opt {
                                        if let Some(cand_obj) = payload.get("candidate") {
                                            if let Some(cand_str) = cand_obj.get("candidate").and_then(|v| v.as_str()) {
                                                let sdp_mid = cand_obj.get("sdpMid").and_then(|v| v.as_str()).map(ToString::to_string);
                                                let sdp_mline_index = cand_obj.get("sdpMLineIndex").and_then(|v| v.as_u64()).map(|n| n as u16);
                                                let _ = pc
                                                    .add_ice_candidate(RTCIceCandidateInit {
                                                        candidate: cand_str.to_string(),
                                                        sdp_mid,
                                                        sdp_mline_index,
                                                        username_fragment: None,
                                                    })
                                                    .await;
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    });

    HostDaemonHandle {
        peer_id,
        engine,
        registered,
        is_registered,
        shutdown_tx,
    }
}
