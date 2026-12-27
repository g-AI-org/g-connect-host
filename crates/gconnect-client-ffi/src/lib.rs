use anyhow::{Context, bail};
use gconnect_protocol::crypto::{AuthTranscript, StoredKeypair};
use gconnect_protocol::{
    AuthChallenge, AuthHello, AuthOk, AuthVerify, Envelope, IdentityKeypair, PublicIdentity,
    StatusRequest, StatusResponse, SystemClock, Clock, random_nonce_b64url,
};
use gconnect_signaling::{
    PeerJsClient, PeerJsEvent, SelectedRoute, SignalingConfig, WebRtcEndpointConfig,
    extract_sdp_dtls_fingerprint, inspect_selected_route,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::{Notify, mpsc};
use uuid::Uuid;
use webrtc::api::APIBuilder;
use webrtc::data_channel::RTCDataChannel;
use webrtc::ice_transport::ice_candidate::RTCIceCandidateInit;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;

/// Native Rust G-Connect client session over PeerJS signaling + WebRTC DataChannel
/// with verified DTLS certificate fingerprint binding.
pub struct NativeClientSession {
    pub pc: Arc<RTCPeerConnection>,
    pub dc: Arc<RTCDataChannel>,
    pub local_dtls_fp: String,
    pub remote_dtls_fp: String,
    sig: PeerJsClient,
    inbound_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Envelope>>,
}

impl NativeClientSession {
    pub async fn connect(
        signaling: SignalingConfig,
        webrtc_cfg: WebRtcEndpointConfig,
        host_peer_id: &str,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        let local_peer_id = format!("gc-cli-{}", Uuid::new_v4().simple());
        let conn_id = format!("dc_{}", Uuid::new_v4().simple());
        let (sig, mut sig_events) = PeerJsClient::start(signaling, local_peer_id);

        // Wait for PeerJS registration.
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                bail!("signaling_unavailable: timed out waiting for PeerJS registration");
            }
            match tokio::time::timeout(rem, sig_events.recv()).await {
                Ok(Some(PeerJsEvent::Registered { .. })) => break,
                Ok(Some(PeerJsEvent::FatalError(e))) => bail!("signaling_unavailable: {e}"),
                Ok(None) => bail!("signaling_unavailable: channel closed"),
                Ok(_) => continue,
                Err(_) => bail!("signaling_unavailable: registration timeout"),
            }
        }

        let api = APIBuilder::new().build();
        let pc = Arc::new(api.new_peer_connection(webrtc_cfg.to_rtc_configuration()).await?);
        let dc = pc.create_data_channel("g-connect-v1", None).await?;

        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel::<Envelope>();
        let open_notify = Arc::new(Notify::new());
        let open_cb = Arc::clone(&open_notify);
        dc.on_open(Box::new(move || {
            open_cb.notify_waiters();
            Box::pin(async {})
        }));
        dc.on_message(Box::new(move |msg| {
            let tx = inbound_tx.clone();
            Box::pin(async move {
                if let Ok(txt) = std::str::from_utf8(&msg.data) {
                    if let Ok(env) = serde_json::from_str::<Envelope>(txt) {
                        let _ = tx.send(env);
                    }
                }
            })
        }));

        let offer = pc.create_offer(None).await?;
        let mut gather_done = pc.gathering_complete_promise().await;
        pc.set_local_description(offer).await?;
        let _ = tokio::time::timeout(Duration::from_secs(4), gather_done.recv()).await;
        let local_desc = pc.local_description().await.context("missing local SDP")?;
        let local_dtls_fp = extract_sdp_dtls_fingerprint(&local_desc.sdp)
            .context("missing client DTLS fingerprint")?;

        sig.send_offer(
            host_peer_id,
            &conn_id,
            "g-connect-v1",
            &local_desc.sdp,
            serde_json::json!({ "v": 1, "protocol": "g-connect" }),
        );

        let mut remote_dtls_fp: Option<String> = None;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                bail!("peer_unavailable: timed out waiting for WebRTC answer / DataChannel open");
            }
            tokio::select! {
                _ = open_notify.notified(), if remote_dtls_fp.is_some() => break,
                ev = tokio::time::timeout(rem, sig_events.recv()) => {
                    match ev {
                        Ok(Some(PeerJsEvent::PeerUnavailable { peer_id })) => {
                            bail!("peer_unavailable: host '{peer_id}' is offline");
                        }
                        Ok(Some(PeerJsEvent::Message(msg))) => {
                            if msg.msg_type == "ANSWER" {
                                if let Some(sdp) = msg.payload.as_ref()
                                    .and_then(|p| p.get("sdp"))
                                    .and_then(|s| s.get("sdp"))
                                    .and_then(|v| v.as_str())
                                {
                                    remote_dtls_fp = extract_sdp_dtls_fingerprint(sdp);
                                    pc.set_remote_description(RTCSessionDescription::answer(sdp.to_string())?).await?;
                                    if dc.ready_state() == webrtc::data_channel::data_channel_state::RTCDataChannelState::Open {
                                        break;
                                    }
                                }
                            } else if msg.msg_type == "CANDIDATE" {
                                if let Some(cand) = msg.payload.as_ref().and_then(|p| p.get("candidate")) {
                                    if let Some(c_str) = cand.get("candidate").and_then(|v| v.as_str()) {
                                        let _ = pc.add_ice_candidate(RTCIceCandidateInit {
                                            candidate: c_str.to_string(),
                                            sdp_mid: cand.get("sdpMid").and_then(|v| v.as_str()).map(ToString::to_string),
                                            sdp_mline_index: cand.get("sdpMLineIndex").and_then(|v| v.as_u64()).map(|n| n as u16),
                                            username_fragment: None,
                                        }).await;
                                    }
                                }
                            }
                        }
                        Ok(Some(_)) => {}
                        Ok(None) => bail!("signaling closed before WebRTC established"),
                        Err(_) => bail!("timed out establishing WebRTC session"),
                    }
                }
            }
        }

        let remote_dtls_fp = remote_dtls_fp.context("missing host DTLS fingerprint")?;
        Ok(Self {
            pc,
            dc,
            local_dtls_fp,
            remote_dtls_fp,
            sig,
            inbound_rx: tokio::sync::Mutex::new(inbound_rx),
        })
    }

    /// Explicitly disconnects from the PeerJS signaling server while keeping the live WebRTC DataChannel open.
    pub fn drop_signaling(&self) {
        self.sig.close();
    }

    pub async fn request(&self, env: &Envelope, timeout: Duration) -> anyhow::Result<Envelope> {
        let raw = serde_json::to_string(env)?;
        self.dc.send_text(raw).await?;
        let mut rx = self.inbound_rx.lock().await;
        let resp = tokio::time::timeout(timeout, rx.recv())
            .await
            .context("timed out waiting for host response")?
            .context("datachannel closed")?;
        Ok(resp)
    }

    pub async fn authenticate_paired(
        &self,
        client_kp: &IdentityKeypair,
        expected_host: Option<&PublicIdentity>,
        pairing_token: Option<String>,
        client_name: Option<String>,
    ) -> anyhow::Result<(AuthOk, PublicIdentity)> {
        let now = SystemClock.now_ms();
        let client_nonce = random_nonce_b64url();
        let hello = Envelope::new(
            "auth_hello",
            format!("auth_hello_{}", Uuid::new_v4().simple()),
            now,
            &AuthHello {
                client_id: client_kp.id(),
                client_nonce: client_nonce.clone(),
                client_dtls_fp: self.local_dtls_fp.clone(),
                pairing_token,
                client_public_key_b64url: Some(client_kp.public_key_b64url()),
                client_name,
            },
        )?;
        let resp = self.request(&hello, Duration::from_secs(5)).await?;
        if resp.msg_type == "error" {
            bail!("host rejected auth_hello: {}", resp.payload);
        }
        let challenge: AuthChallenge = resp.parse_payload()?;

        // Verify host identity against pinned pairing record if already paired.
        let host_pub = PublicIdentity {
            id: challenge.host_id.clone(),
            public_key_b64url: challenge.host_public_key_b64url.clone(),
        };
        if let Some(expected) = expected_host {
            if expected != &host_pub {
                bail!("host_identity_changed: host public identity does not match pinned record");
            }
        }
        if challenge.host_dtls_fp != self.remote_dtls_fp {
            bail!("channel_binding_mismatch: host DTLS fingerprint mismatch");
        }

        let host_tr = AuthTranscript {
            role: "host".to_string(),
            session_id: challenge.session_id.clone(),
            client_id: client_kp.id(),
            host_id: host_pub.id.clone(),
            client_nonce: client_nonce.clone(),
            host_nonce: challenge.host_nonce.clone(),
            client_dtls_fp: self.local_dtls_fp.clone(),
            host_dtls_fp: self.remote_dtls_fp.clone(),
        };
        host_tr
            .verify(&host_pub, &challenge.host_signature)
            .context("invalid host signature in auth_challenge")?;

        let client_tr = AuthTranscript {
            role: "client".to_string(),
            ..host_tr
        };
        let sig = client_tr.sign(client_kp)?;
        let verify_env = Envelope::new(
            "auth_verify",
            format!("auth_verify_{}", Uuid::new_v4().simple()),
            SystemClock.now_ms(),
            &AuthVerify {
                session_id: challenge.session_id,
                client_signature: sig,
            },
        )?;
        let ok_resp = self.request(&verify_env, Duration::from_secs(5)).await?;
        if ok_resp.msg_type == "error" {
            bail!("host rejected auth_verify: {}", ok_resp.payload);
        }
        let auth_ok: AuthOk = ok_resp.parse_payload()?;
        Ok((auth_ok, host_pub))
    }

    pub async fn fetch_status(&self, expected_installation_id: Option<String>) -> anyhow::Result<StatusResponse> {
        let req = Envelope::new(
            "status_request",
            format!("status_{}", Uuid::new_v4().simple()),
            SystemClock.now_ms(),
            &StatusRequest {
                expected_installation_id,
            },
        )?;
        let resp = self.request(&req, Duration::from_secs(5)).await?;
        if resp.msg_type == "error" {
            bail!("status_request error: {}", resp.payload);
        }
        Ok(resp.parse_payload()?)
    }

    pub async fn selected_route(&self) -> SelectedRoute {
        inspect_selected_route(&self.pc).await
    }

    pub async fn close(&self) {
        self.sig.close();
        let _ = self.pc.close().await;
    }
}

// --- C-ABI Bridge for native macOS SwiftUI client ---

static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);
static SESSIONS: OnceLock<Mutex<HashMap<u64, Arc<NativeClientSession>>>> = OnceLock::new();

fn rt() -> &'static tokio::runtime::Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime")
    })
}

fn sessions() -> &'static Mutex<HashMap<u64, Arc<NativeClientSession>>> {
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Deserialize)]
struct OpenConfigFfi {
    signaling: SignalingConfig,
    webrtc: WebRtcEndpointConfig,
    host_peer_id: String,
    #[serde(default = "default_timeout")]
    timeout_ms: u64,
    #[serde(default)]
    client_keypair: Option<StoredKeypair>,
    #[serde(default)]
    expected_host: Option<PublicIdentity>,
    #[serde(default)]
    pairing_token: Option<String>,
    #[serde(default)]
    client_name: Option<String>,
}

fn default_timeout() -> u64 {
    10_000
}

#[derive(Serialize)]
struct OpenResultFfi {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    handle: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_identity: Option<PublicIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth: Option<AuthOk>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn to_c_string(s: String) -> *mut c_char {
    CString::new(s).unwrap_or_else(|_| CString::new("{}").unwrap()).into_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gconnect_client_version() -> *const c_char {
    c"g-connect/v1".as_ptr()
}

#[unsafe(no_mangle)]
pub extern "C" fn gconnect_session_open(config_json: *const c_char) -> *mut c_char {
    if config_json.is_null() {
        return to_c_string(
            serde_json::to_string(&OpenResultFfi {
                ok: false,
                handle: None,
                host_identity: None,
                auth: None,
                error: Some("null config_json".to_string()),
            })
            .unwrap(),
        );
    }
    let raw = unsafe { CStr::from_ptr(config_json) }.to_string_lossy();
    let parsed: Result<OpenConfigFfi, _> = serde_json::from_str(&raw);
    let cfg = match parsed {
        Ok(c) => c,
        Err(e) => {
            return to_c_string(
                serde_json::to_string(&OpenResultFfi {
                    ok: false,
                    handle: None,
                    host_identity: None,
                    auth: None,
                    error: Some(format!("invalid config json: {e}")),
                })
                .unwrap(),
            );
        }
    };

    let result = rt().block_on(async move {
        let session = NativeClientSession::connect(
            cfg.signaling,
            cfg.webrtc,
            &cfg.host_peer_id,
            Duration::from_millis(cfg.timeout_ms),
        )
        .await?;

        let (auth, host_id) = if let Some(stored_kp) = cfg.client_keypair {
            let kp = IdentityKeypair::from_stored(&stored_kp)?;
            let (a, h) = session
                .authenticate_paired(&kp, cfg.expected_host.as_ref(), cfg.pairing_token, cfg.client_name)
                .await?;
            (Some(a), Some(h))
        } else {
            (None, None)
        };

        let id = NEXT_HANDLE.fetch_add(1, Ordering::SeqCst);
        sessions().lock().unwrap().insert(id, Arc::new(session));
        Ok::<_, anyhow::Error>((id, auth, host_id))
    });

    match result {
        Ok((handle, auth, host_identity)) => to_c_string(
            serde_json::to_string(&OpenResultFfi {
                ok: true,
                handle: Some(handle),
                host_identity,
                auth,
                error: None,
            })
            .unwrap(),
        ),
        Err(e) => to_c_string(
            serde_json::to_string(&OpenResultFfi {
                ok: false,
                handle: None,
                host_identity: None,
                auth: None,
                error: Some(e.to_string()),
            })
            .unwrap(),
        ),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn gconnect_session_request(
    handle: u64,
    envelope_json: *const c_char,
    timeout_ms: u32,
) -> *mut c_char {
    let session = sessions().lock().unwrap().get(&handle).cloned();
    let Some(session) = session else {
        return to_c_string(serde_json::json!({ "ok": false, "error": "invalid session handle" }).to_string());
    };
    if envelope_json.is_null() {
        return to_c_string(serde_json::json!({ "ok": false, "error": "null envelope" }).to_string());
    }
    let raw = unsafe { CStr::from_ptr(envelope_json) }.to_string_lossy();
    let Ok(env) = serde_json::from_str::<Envelope>(&raw) else {
        return to_c_string(serde_json::json!({ "ok": false, "error": "invalid envelope json" }).to_string());
    };

    let res = rt().block_on(async move {
        session
            .request(&env, Duration::from_millis(timeout_ms.max(500) as u64))
            .await
    });
    match res {
        Ok(reply) => to_c_string(serde_json::json!({ "ok": true, "envelope": reply }).to_string()),
        Err(e) => to_c_string(serde_json::json!({ "ok": false, "error": e.to_string() }).to_string()),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn gconnect_session_route(handle: u64) -> *mut c_char {
    let session = sessions().lock().unwrap().get(&handle).cloned();
    let Some(session) = session else {
        return to_c_string(serde_json::json!({ "path": "unknown" }).to_string());
    };
    let route = rt().block_on(async move { session.selected_route().await });
    to_c_string(serde_json::to_string(&route).unwrap_or_else(|_| "{}".to_string()))
}

#[unsafe(no_mangle)]
pub extern "C" fn gconnect_session_close(handle: u64) {
    if let Some(session) = sessions().lock().unwrap().remove(&handle) {
        rt().block_on(async move {
            session.close().await;
        });
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn gconnect_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: Pointer came from `CString::into_raw` in this library.
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}
