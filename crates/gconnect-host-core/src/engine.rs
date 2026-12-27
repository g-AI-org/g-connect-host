use async_trait::async_trait;
use gconnect_protocol::crypto::{AuthTranscript, normalize_dtls_fingerprint};
use gconnect_protocol::{
    AuthChallenge, AuthHello, AuthOk, AuthVerify, BootCancelRequest, BootStageRequest,
    Capabilities, Clock, Envelope, ErrorCode, Grant, GrantAck, GrantUpdate, GuestDecision,
    GuestHello, GuestInvitationManager, GuestPending, InputEvent, LOGIN_REQUEST_MAX_TTL_MS,
    LockState, LoginCancel, LoginMode, LoginPrompt, LoginResponse, LoginResult, LoginStart,
    MediaStart, MediaStop, PROTOCOL_VERSION, PingPayload, RestartRequest, StatusRequest,
    StatusResponse, random_nonce_b64url,
};
use std::collections::{BTreeSet, HashSet};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

use crate::boot::BootIdentity;
use crate::login::{LoginBackend, LoginStepOutcome};
use crate::sbm::SbmAdapter;
use crate::store::HostStore;

#[async_trait]
pub trait GuestApprovalHandler: Send + Sync {
    async fn decide(
        &self,
        guest_label: &str,
        verification_code: &str,
        requested_input: bool,
    ) -> (bool, bool, bool, String);
}

#[async_trait]
pub trait MediaSessionController: Send + Sync {
    fn is_worker_running(&self) -> bool;
    fn supports_vaapi(&self) -> bool;
    async fn start_worker(
        &self,
        session_id: &str,
        allow_input: bool,
        force_relay: bool,
    ) -> Result<String, (ErrorCode, String)>;
    async fn stop_worker(&self, session_id: &str, reason: &str);
    async fn forward_input(&self, session_id: &str, event: InputEvent) -> Result<(), (ErrorCode, String)>;
}

pub struct NoopMediaController {
    running: Mutex<bool>,
    vaapi: bool,
    received_inputs: Mutex<Vec<InputEvent>>,
}

impl NoopMediaController {
    pub fn new(vaapi: bool) -> Self {
        Self {
            running: Mutex::new(false),
            vaapi,
            received_inputs: Mutex::new(vec![]),
        }
    }

    pub fn received_inputs(&self) -> Vec<InputEvent> {
        self.received_inputs.lock().unwrap().clone()
    }
}

#[async_trait]
impl MediaSessionController for NoopMediaController {
    fn is_worker_running(&self) -> bool {
        *self.running.lock().unwrap()
    }

    fn supports_vaapi(&self) -> bool {
        self.vaapi
    }

    async fn start_worker(
        &self,
        _session_id: &str,
        _allow_input: bool,
        _force_relay: bool,
    ) -> Result<String, (ErrorCode, String)> {
        *self.running.lock().unwrap() = true;
        Ok(format!("media_{}", Uuid::new_v4().simple()))
    }

    async fn stop_worker(&self, _session_id: &str, _reason: &str) {
        *self.running.lock().unwrap() = false;
    }

    async fn forward_input(&self, _session_id: &str, event: InputEvent) -> Result<(), (ErrorCode, String)> {
        self.received_inputs.lock().unwrap().push(event);
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub enum AuthState {
    Unauthenticated,
    ChallengeSent {
        session_id: String,
        client_id: String,
        client_nonce: String,
        host_nonce: String,
        client_dtls_fp: String,
        host_dtls_fp: String,
    },
    AuthenticatedPaired {
        session_id: String,
        client_id: String,
    },
    AuthenticatedGuest {
        session_id: String,
        guest_id: String,
        grants: BTreeSet<Grant>,
    },
}

#[derive(Debug, Clone)]
pub struct SessionContext {
    pub auth: AuthState,
    pub peer_dtls_fp: String,
    pub local_dtls_fp: String,
    pub active_media_session_id: Option<String>,
    pub media_input_granted: bool,
    pub active_login_attempt_id: Option<String>,
}

impl SessionContext {
    pub fn new(local_dtls_fp: impl Into<String>, peer_dtls_fp: impl Into<String>) -> Self {
        Self {
            auth: AuthState::Unauthenticated,
            peer_dtls_fp: peer_dtls_fp.into(),
            local_dtls_fp: local_dtls_fp.into(),
            active_media_session_id: None,
            media_input_granted: false,
            active_login_attempt_id: None,
        }
    }

    pub fn session_id(&self) -> Option<&str> {
        match &self.auth {
            AuthState::AuthenticatedPaired { session_id, .. }
            | AuthState::AuthenticatedGuest { session_id, .. }
            | AuthState::ChallengeSent { session_id, .. } => Some(session_id),
            AuthState::Unauthenticated => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEffect {
    None,
    Disconnect(String),
    RevokedClient(String),
    MediaStarted { media_session_id: String, granted_input: bool },
    MediaStopped { reason: String },
}

#[derive(Debug, Clone)]
pub struct SessionOutcome {
    pub responses: Vec<Envelope>,
    pub effect: SessionEffect,
}

pub struct HostSessionEngine {
    pub store: Mutex<HostStore>,
    pub boot: Mutex<BootIdentity>,
    pub clock: Arc<dyn Clock>,
    pub login: Arc<dyn LoginBackend>,
    pub sbm: Arc<dyn SbmAdapter>,
    pub media: Arc<dyn MediaSessionController>,
    pub guests: Mutex<GuestInvitationManager>,
    pub guest_approver: Option<Arc<dyn GuestApprovalHandler>>,
    seen_request_ids: Mutex<HashSet<String>>,
}

impl HostSessionEngine {
    pub fn new(
        store: HostStore,
        boot: BootIdentity,
        clock: Arc<dyn Clock>,
        login: Arc<dyn LoginBackend>,
        sbm: Arc<dyn SbmAdapter>,
        media: Arc<dyn MediaSessionController>,
        guest_approver: Option<Arc<dyn GuestApprovalHandler>>,
    ) -> Self {
        Self {
            store: Mutex::new(store),
            boot: Mutex::new(boot),
            clock,
            login,
            sbm,
            media,
            guests: Mutex::new(GuestInvitationManager::new()),
            guest_approver,
            seen_request_ids: Mutex::new(HashSet::new()),
        }
    }

    pub fn mark_request_seen(&self, request_id: &str) {
        self.seen_request_ids
            .lock()
            .unwrap()
            .insert(request_id.to_string());
    }

    pub fn simulate_daemon_restart(&self) {
        let mut b = self.boot.lock().unwrap();
        *b = b.restart_daemon();
    }

    fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    fn effective_grants_for(&self, ctx: &SessionContext) -> Result<(BTreeSet<Grant>, u64, bool), (ErrorCode, String)> {
        match &ctx.auth {
            AuthState::AuthenticatedPaired { client_id, .. } => {
                let store = self.store.lock().unwrap();
                let Some(client) = store.config.clients.get(client_id) else {
                    return Err((ErrorCode::UnknownClient, "Client is not enrolled.".to_string()));
                };
                if client.revoked {
                    return Err((ErrorCode::ClientRevoked, "Client access has been revoked.".to_string()));
                }
                Ok((client.grants.clone(), client.grant_revision, false))
            }
            AuthState::AuthenticatedGuest { grants, .. } => Ok((grants.clone(), 1, true)),
            AuthState::Unauthenticated | AuthState::ChallengeSent { .. } => {
                Err((ErrorCode::Unauthenticated, "Authentication required.".to_string()))
            }
        }
    }

    fn check_grant(&self, ctx: &SessionContext, required: Grant) -> Result<(BTreeSet<Grant>, u64, bool), (ErrorCode, String)> {
        let (grants, rev, is_guest) = self.effective_grants_for(ctx)?;
        if is_guest && !required.is_allowed_for_guest() {
            return Err((
                ErrorCode::PermissionDenied,
                "Temporary guest sessions cannot perform this action.".to_string(),
            ));
        }
        if !grants.contains(&required) {
            return Err((
                ErrorCode::PermissionDenied,
                format!("Missing required grant: {required:?}"),
            ));
        }
        Ok((grants, rev, is_guest))
    }

    fn err_outcome(&self, req_id: &str, code: ErrorCode, msg: impl Into<String>) -> SessionOutcome {
        SessionOutcome {
            responses: vec![Envelope::error(req_id, self.now_ms(), code, msg)],
            effect: SessionEffect::None,
        }
    }

    pub async fn handle_message(&self, ctx: &mut SessionContext, env: Envelope) -> SessionOutcome {
        let now = self.now_ms();

        // 1. Reject unsupported protocol versions before any privilege or state mutation.
        if env.v != PROTOCOL_VERSION {
            return SessionOutcome {
                responses: vec![Envelope::error(
                    &env.request_id,
                    now,
                    ErrorCode::UnsupportedProtocolVersion,
                    format!("Unsupported protocol version {}; expected {PROTOCOL_VERSION}.", env.v),
                )],
                effect: SessionEffect::Disconnect("unsupported_protocol_version".to_string()),
            };
        }

        // 2. Enforce per-boot single-use request IDs for all non-ping/input messages.
        let exempt_dedup = matches!(env.msg_type.as_str(), "ping" | "input_event");
        if !exempt_dedup {
            let mut seen = self.seen_request_ids.lock().unwrap();
            if !seen.insert(env.request_id.clone()) {
                return self.err_outcome(
                    &env.request_id,
                    ErrorCode::DuplicateRequest,
                    "Duplicate or replayed request_id rejected.",
                );
            }
        }

        match env.msg_type.as_str() {
            "ping" => {
                let p: PingPayload = env.parse_payload().unwrap_or(PingPayload { seq: 0 });
                SessionOutcome {
                    responses: vec![Envelope::new("pong", &env.request_id, now, &p).unwrap()],
                    effect: SessionEffect::None,
                }
            }
            "auth_hello" => self.handle_auth_hello(ctx, env).await,
            "auth_verify" => self.handle_auth_verify(ctx, env).await,
            "guest_hello" => self.handle_guest_hello(ctx, env).await,
            "status_request" => self.handle_status_request(ctx, env).await,
            "grant_update" => self.handle_grant_update(ctx, env).await,
            "media_start" => self.handle_media_start(ctx, env).await,
            "media_stop" => self.handle_media_stop(ctx, env).await,
            "input_event" => self.handle_input_event(ctx, env).await,
            "login_start" => self.handle_login_start(ctx, env).await,
            "login_response" => self.handle_login_response(ctx, env).await,
            "login_cancel" => self.handle_login_cancel(ctx, env).await,
            "boot_targets_request" => self.handle_boot_targets_request(ctx, env).await,
            "boot_stage_request" => self.handle_boot_stage_request(ctx, env).await,
            "boot_cancel_request" => self.handle_boot_cancel_request(ctx, env).await,
            "restart_request" => self.handle_restart_request(ctx, env).await,
            other => self.err_outcome(
                &env.request_id,
                ErrorCode::PermissionDenied,
                format!("Unsupported message type '{other}'."),
            ),
        }
    }

    async fn handle_auth_hello(&self, ctx: &mut SessionContext, env: Envelope) -> SessionOutcome {
        let now = self.now_ms();
        let Ok(hello) = env.parse_payload::<AuthHello>() else {
            return self.err_outcome(&env.request_id, ErrorCode::Unauthenticated, "Malformed auth_hello.");
        };

        // Bind claimed client DTLS fingerprint to the actual transport DTLS fingerprint.
        let Ok(claimed_fp) = normalize_dtls_fingerprint(&hello.client_dtls_fp) else {
            return self.err_outcome(&env.request_id, ErrorCode::ChannelBindingMismatch, "Invalid client DTLS fingerprint.");
        };
        let Ok(actual_peer_fp) = normalize_dtls_fingerprint(&ctx.peer_dtls_fp) else {
            return self.err_outcome(&env.request_id, ErrorCode::ChannelBindingMismatch, "Missing transport peer DTLS fingerprint.");
        };
        if claimed_fp != actual_peer_fp {
            return self.err_outcome(
                &env.request_id,
                ErrorCode::ChannelBindingMismatch,
                "Client DTLS fingerprint does not match active WebRTC transport.",
            );
        }
        let Ok(local_fp) = normalize_dtls_fingerprint(&ctx.local_dtls_fp) else {
            return self.err_outcome(&env.request_id, ErrorCode::ChannelBindingMismatch, "Missing host DTLS fingerprint.");
        };

        let mut store = self.store.lock().unwrap();
        // Optional first-time local pairing token enrollment.
        if let Some(token) = hello.pairing_token.as_deref() {
            let Some(pub_key) = hello.client_public_key_b64url.as_deref() else {
                return self.err_outcome(&env.request_id, ErrorCode::UnknownClient, "Missing public key for pairing.");
            };
            let name = hello.client_name.as_deref().unwrap_or("Paired Client");
            if let Err(msg) = store.consume_pairing_token(token, &hello.client_id, pub_key, name, self.clock.as_ref()) {
                return self.err_outcome(&env.request_id, ErrorCode::UnknownClient, msg);
            }
        }

        let Some(client) = store.config.clients.get(&hello.client_id) else {
            // Never disclose OS details, boot_id, or installation metadata to unknown clients!
            return self.err_outcome(&env.request_id, ErrorCode::UnknownClient, "Client is not paired with this host.");
        };
        if client.revoked {
            return self.err_outcome(&env.request_id, ErrorCode::ClientRevoked, "Client access has been revoked.");
        }

        let session_id = format!("sess_{}", Uuid::new_v4().simple());
        let host_nonce = random_nonce_b64url();
        let host_id = store.installation_id().to_string();
        let host_public_key_b64url = store.keypair().public_key_b64url();

        let transcript = AuthTranscript {
            role: "host".to_string(),
            session_id: session_id.clone(),
            client_id: hello.client_id.clone(),
            host_id: host_id.clone(),
            client_nonce: hello.client_nonce.clone(),
            host_nonce: host_nonce.clone(),
            client_dtls_fp: actual_peer_fp.clone(),
            host_dtls_fp: local_fp.clone(),
        };
        let Ok(host_signature) = transcript.sign(store.keypair()) else {
            return self.err_outcome(&env.request_id, ErrorCode::InvalidSignature, "Host signing error.");
        };

        ctx.auth = AuthState::ChallengeSent {
            session_id: session_id.clone(),
            client_id: hello.client_id,
            client_nonce: hello.client_nonce,
            host_nonce: host_nonce.clone(),
            client_dtls_fp: actual_peer_fp,
            host_dtls_fp: local_fp.clone(),
        };

        let challenge = AuthChallenge {
            session_id,
            host_id,
            host_public_key_b64url,
            host_nonce,
            host_dtls_fp: local_fp,
            host_signature,
        };
        SessionOutcome {
            responses: vec![Envelope::new("auth_challenge", &env.request_id, now, &challenge).unwrap()],
            effect: SessionEffect::None,
        }
    }

    async fn handle_auth_verify(&self, ctx: &mut SessionContext, env: Envelope) -> SessionOutcome {
        let now = self.now_ms();
        let Ok(verify) = env.parse_payload::<AuthVerify>() else {
            return self.err_outcome(&env.request_id, ErrorCode::Unauthenticated, "Malformed auth_verify.");
        };
        let AuthState::ChallengeSent {
            session_id,
            client_id,
            client_nonce,
            host_nonce,
            client_dtls_fp,
            host_dtls_fp,
        } = ctx.auth.clone()
        else {
            return self.err_outcome(&env.request_id, ErrorCode::Unauthenticated, "No pending challenge.");
        };

        if verify.session_id != session_id {
            return self.err_outcome(&env.request_id, ErrorCode::ChannelBindingMismatch, "Session ID mismatch.");
        }

        let store = self.store.lock().unwrap();
        let Some(client) = store.config.clients.get(&client_id) else {
            return self.err_outcome(&env.request_id, ErrorCode::UnknownClient, "Client not found.");
        };
        if client.revoked {
            return self.err_outcome(&env.request_id, ErrorCode::ClientRevoked, "Client revoked.");
        }

        let transcript = AuthTranscript {
            role: "client".to_string(),
            session_id: session_id.clone(),
            client_id: client_id.clone(),
            host_id: store.installation_id().to_string(),
            client_nonce,
            host_nonce,
            client_dtls_fp,
            host_dtls_fp,
        };
        if transcript
            .verify(&client.public_identity(), &verify.client_signature)
            .is_err()
        {
            ctx.auth = AuthState::Unauthenticated;
            return self.err_outcome(&env.request_id, ErrorCode::InvalidSignature, "Invalid client signature.");
        }

        let ok_payload = AuthOk {
            session_id: session_id.clone(),
            installation_id: store.installation_id().to_string(),
            grant_revision: client.grant_revision,
            effective_grants: client.grants.iter().copied().collect(),
        };
        ctx.auth = AuthState::AuthenticatedPaired {
            session_id,
            client_id,
        };
        SessionOutcome {
            responses: vec![Envelope::new("auth_ok", &env.request_id, now, &ok_payload).unwrap()],
            effect: SessionEffect::None,
        }
    }

    async fn handle_guest_hello(&self, ctx: &mut SessionContext, env: Envelope) -> SessionOutcome {
        let now = self.now_ms();
        let Ok(hello) = env.parse_payload::<GuestHello>() else {
            return self.err_outcome(&env.request_id, ErrorCode::InvitationInvalid, "Malformed guest_hello.");
        };
        // Verify DTLS channel binding for guests too.
        let Ok(claimed_fp) = normalize_dtls_fingerprint(&hello.client_dtls_fp) else {
            return self.err_outcome(&env.request_id, ErrorCode::ChannelBindingMismatch, "Invalid guest DTLS fingerprint.");
        };
        let Ok(actual_fp) = normalize_dtls_fingerprint(&ctx.peer_dtls_fp) else {
            return self.err_outcome(&env.request_id, ErrorCode::ChannelBindingMismatch, "Missing peer DTLS fingerprint.");
        };
        if claimed_fp != actual_fp {
            return self.err_outcome(&env.request_id, ErrorCode::ChannelBindingMismatch, "Guest DTLS fingerprint mismatch.");
        }

        // Guest support only operates in an unlocked graphical session.
        if self.login.current_lock_state() != LockState::Unlocked {
            return self.err_outcome(
                &env.request_id,
                ErrorCode::SessionLocked,
                "Temporary guest access requires an unlocked local desktop session.",
            );
        }

        let session_id = format!("guest_{}", Uuid::new_v4().simple());
        let (sas, expires_at_ms) = {
            let mut mgr = self.guests.lock().unwrap();
            let expires = mgr.active().map(|a| a.expires_at_ms).unwrap_or(now);
            match mgr.consume(&hello.invitation_id, &hello.proof_secret, &session_id, self.clock.as_ref()) {
                Ok(code) => (code, expires),
                Err(e) => return self.err_outcome(&env.request_id, e.error_code(), e.to_string()),
            }
        };

        let pending = GuestPending {
            session_id: session_id.clone(),
            verification_code: sas.clone(),
            expires_at_ms,
        };

        let (approved, granted_view, granted_input, reason) = match &self.guest_approver {
            Some(handler) => {
                handler
                    .decide(&hello.guest_label, &sas, hello.requested_input)
                    .await
            }
            None => (false, false, false, "No local approver available.".to_string()),
        };

        if !approved || !granted_view {
            let decision = GuestDecision {
                session_id,
                approved: false,
                granted_view: false,
                granted_input: false,
                reason: reason.clone(),
            };
            return SessionOutcome {
                responses: vec![
                    Envelope::new("guest_pending", &env.request_id, now, &pending).unwrap(),
                    Envelope::new("guest_decision", &env.request_id, now, &decision).unwrap(),
                ],
                effect: SessionEffect::Disconnect("guest_declined".to_string()),
            };
        }

        let mut grants = BTreeSet::new();
        grants.insert(Grant::View);
        if granted_input {
            grants.insert(Grant::Input);
        }
        ctx.auth = AuthState::AuthenticatedGuest {
            session_id: session_id.clone(),
            guest_id: format!("guest_{}", Uuid::new_v4().simple()),
            grants,
        };

        let decision = GuestDecision {
            session_id,
            approved: true,
            granted_view: true,
            granted_input,
            reason,
        };
        SessionOutcome {
            responses: vec![
                Envelope::new("guest_pending", &env.request_id, now, &pending).unwrap(),
                Envelope::new("guest_decision", &env.request_id, now, &decision).unwrap(),
            ],
            effect: SessionEffect::None,
        }
    }

    async fn handle_status_request(&self, ctx: &mut SessionContext, env: Envelope) -> SessionOutcome {
        let now = self.now_ms();
        let (grants, grant_revision, _) = match self.check_grant(ctx, Grant::Status) {
            Ok(v) => v,
            Err((code, msg)) => return self.err_outcome(&env.request_id, code, msg),
        };
        let req: StatusRequest = env.parse_payload().unwrap_or_default();
        let store = self.store.lock().unwrap();
        if let Some(expected) = req.expected_installation_id.as_deref() {
            if expected != store.installation_id() {
                return self.err_outcome(
                    &env.request_id,
                    ErrorCode::HostIdentityChanged,
                    "Connected installation ID does not match expected installation.",
                );
            }
        }
        let boot = self.boot.lock().unwrap();
        let lock_state = self.login.current_lock_state();
        let caps = Capabilities {
            desktop_view: true,
            desktop_input: true,
            os_login: self.login.supports_interactive(),
            auto_login: self.login.supports_auto_login() && !store.config.local_auto_login_users.is_empty(),
            sbm_boot_select: self.sbm.is_supported(),
            graceful_restart: self.sbm.supports_restart(),
            vaapi_h264: self.media.supports_vaapi(),
        };
        let resp = StatusResponse {
            machine_id: store.config.machine_id.clone(),
            machine_name: store.config.machine_name.clone(),
            installation_id: store.installation_id().to_string(),
            os_id: store.config.os_id.clone(),
            os_name: store.config.os_name.clone(),
            boot_id: boot.boot_id.clone(),
            daemon_instance_id: boot.daemon_instance_id.clone(),
            lock_state,
            grant_revision,
            effective_grants: grants.into_iter().collect(),
            capabilities: caps,
            active_session_user: self.login.active_session_user(),
            media_worker_running: self.media.is_worker_running(),
            staged_boot_target: self.sbm.staged_target_id(),
        };
        SessionOutcome {
            responses: vec![Envelope::new("status_response", &env.request_id, now, &resp).unwrap()],
            effect: SessionEffect::None,
        }
    }

    async fn handle_grant_update(&self, ctx: &mut SessionContext, env: Envelope) -> SessionOutcome {
        let now = self.now_ms();
        if let Err((code, msg)) = self.check_grant(ctx, Grant::Enroll) {
            return self.err_outcome(&env.request_id, code, msg);
        }
        let Ok(update) = env.parse_payload::<GrantUpdate>() else {
            return self.err_outcome(&env.request_id, ErrorCode::PermissionDenied, "Malformed grant_update.");
        };

        let mut store = self.store.lock().unwrap();
        let grants: BTreeSet<Grant> = update.grants.into_iter().collect();
        match store.apply_grant_update(
            &update.target_client_id,
            update.target_public_key_b64url.as_deref(),
            update.target_name.as_deref(),
            update.new_revision,
            grants,
            update.revoke,
            self.clock.as_ref(),
        ) {
            Ok(updated) => {
                let ack = GrantAck {
                    target_client_id: updated.client_id.clone(),
                    applied_revision: updated.grant_revision,
                    revoked: updated.revoked,
                    effective_grants: updated.grants.into_iter().collect(),
                };
                let effect = if updated.revoked {
                    SessionEffect::RevokedClient(updated.client_id)
                } else {
                    SessionEffect::None
                };
                SessionOutcome {
                    responses: vec![Envelope::new("grant_ack", &env.request_id, now, &ack).unwrap()],
                    effect,
                }
            }
            Err("stale_grant_revision") => self.err_outcome(
                &env.request_id,
                ErrorCode::StaleGrantRevision,
                "Grant revision is older than or equal to the currently applied revision.",
            ),
            Err(msg) => self.err_outcome(&env.request_id, ErrorCode::PermissionDenied, msg),
        }
    }

    async fn handle_media_start(&self, ctx: &mut SessionContext, env: Envelope) -> SessionOutcome {
        let now = self.now_ms();
        let (grants, _, _) = match self.check_grant(ctx, Grant::View) {
            Ok(v) => v,
            Err((code, msg)) => return self.err_outcome(&env.request_id, code, msg),
        };
        let Ok(req) = env.parse_payload::<MediaStart>() else {
            return self.err_outcome(&env.request_id, ErrorCode::PermissionDenied, "Malformed media_start.");
        };

        let (current_boot, current_daemon) = {
            let b = self.boot.lock().unwrap();
            (b.boot_id.clone(), b.daemon_instance_id.clone())
        };
        if req.boot_id != current_boot {
            return self.err_outcome(&env.request_id, ErrorCode::StaleBootId, "media_start boot_id is stale.");
        }
        if req.daemon_instance_id != current_daemon {
            return self.err_outcome(
                &env.request_id,
                ErrorCode::DaemonRestarted,
                "Host daemon restarted; re-authenticate and refresh status.",
            );
        }
        if self.login.current_lock_state() != LockState::Unlocked {
            return self.err_outcome(
                &env.request_id,
                ErrorCode::SessionLocked,
                "Cannot start desktop media while OS session is locked.",
            );
        }

        let granted_input = req.request_input && grants.contains(&Grant::Input);
        let session_id = ctx.session_id().unwrap_or("unknown").to_string();
        match self
            .media
            .start_worker(&session_id, granted_input, req.force_relay)
            .await
        {
            Ok(media_session_id) => {
                ctx.active_media_session_id = Some(media_session_id.clone());
                ctx.media_input_granted = granted_input;
                let ready = gconnect_protocol::MediaReady {
                    media_session_id: media_session_id.clone(),
                    transport_path: if req.force_relay { "relay" } else { "direct" }.to_string(),
                    encoder: if self.media.supports_vaapi() { "h264_vaapi" } else { "libx264" }.to_string(),
                    width: 1280,
                    height: 800,
                    granted_input,
                };
                SessionOutcome {
                    responses: vec![Envelope::new("media_ready", &env.request_id, now, &ready).unwrap()],
                    effect: SessionEffect::MediaStarted {
                        media_session_id,
                        granted_input,
                    },
                }
            }
            Err((code, msg)) => self.err_outcome(&env.request_id, code, msg),
        }
    }

    async fn handle_media_stop(&self, ctx: &mut SessionContext, env: Envelope) -> SessionOutcome {
        let now = self.now_ms();
        let req: MediaStop = env.parse_payload().unwrap_or(MediaStop {
            media_session_id: ctx.active_media_session_id.clone(),
            reason: "client_requested".to_string(),
        });
        let session_id = ctx.session_id().unwrap_or("unknown").to_string();
        // Always release held keys/buttons before stopping.
        let _ = self.media.forward_input(&session_id, InputEvent::ReleaseAll).await;
        self.media.stop_worker(&session_id, &req.reason).await;
        ctx.active_media_session_id = None;
        ctx.media_input_granted = false;
        SessionOutcome {
            responses: vec![Envelope::new("media_stop", &env.request_id, now, &req).unwrap()],
            effect: SessionEffect::MediaStopped { reason: req.reason },
        }
    }

    async fn handle_input_event(&self, ctx: &mut SessionContext, env: Envelope) -> SessionOutcome {
        if let Err((code, msg)) = self.check_grant(ctx, Grant::Input) {
            return self.err_outcome(&env.request_id, code, msg);
        }
        if !ctx.media_input_granted || ctx.active_media_session_id.is_none() {
            return self.err_outcome(
                &env.request_id,
                ErrorCode::PermissionDenied,
                "Interactive input was not granted for this session.",
            );
        }
        if self.login.current_lock_state() != LockState::Unlocked {
            let sid = ctx.session_id().unwrap_or("unknown").to_string();
            let _ = self.media.forward_input(&sid, InputEvent::ReleaseAll).await;
            self.media.stop_worker(&sid, "session_locked").await;
            ctx.active_media_session_id = None;
            ctx.media_input_granted = false;
            return self.err_outcome(&env.request_id, ErrorCode::SessionLocked, "Session became locked; desktop sharing stopped.");
        }
        let Ok(event) = env.parse_payload::<InputEvent>() else {
            return self.err_outcome(&env.request_id, ErrorCode::PermissionDenied, "Malformed input_event.");
        };
        let sid = ctx.session_id().unwrap_or("unknown").to_string();
        if let Err((code, msg)) = self.media.forward_input(&sid, event).await {
            return self.err_outcome(&env.request_id, code, msg);
        }
        SessionOutcome {
            responses: vec![],
            effect: SessionEffect::None,
        }
    }

    async fn handle_login_start(&self, ctx: &mut SessionContext, env: Envelope) -> SessionOutcome {
        let now = self.now_ms();
        let (grants, _, _) = match self.check_grant(ctx, Grant::OsLogin) {
            Ok(v) => v,
            Err((code, msg)) => return self.err_outcome(&env.request_id, code, msg),
        };
        let Ok(req) = env.parse_payload::<LoginStart>() else {
            return self.err_outcome(&env.request_id, ErrorCode::LoginFailed, "Malformed login_start.");
        };

        let (installation_id, os_name, local_auto_allowed) = {
            let store = self.store.lock().unwrap();
            (
                store.installation_id().to_string(),
                store.config.os_name.clone(),
                store.config.local_auto_login_users.contains(&req.os_user),
            )
        };
        let current_boot = self.boot.lock().unwrap().boot_id.clone();

        if req.installation_id != installation_id {
            return self.err_outcome(&env.request_id, ErrorCode::HostIdentityChanged, "Installation ID mismatch.");
        }
        if req.boot_id != current_boot {
            return self.err_outcome(&env.request_id, ErrorCode::StaleBootId, "Login request is bound to a stale boot_id.");
        }
        if req.expires_at_ms <= now || req.expires_at_ms.saturating_sub(now) > LOGIN_REQUEST_MAX_TTL_MS {
            return self.err_outcome(&env.request_id, ErrorCode::LoginFailed, "Login request expired or TTL exceeds policy.");
        }

        if req.mode == LoginMode::Automatic {
            if !grants.contains(&Grant::AutoLogin) || !local_auto_allowed || !self.login.supports_auto_login() {
                return self.err_outcome(
                    &env.request_id,
                    ErrorCode::AutoLoginDisabled,
                    "Automatic login requires both client grant and local per-user opt-in.",
                );
            }
        }

        match self
            .login
            .start_login(&req.os_user, req.mode, &current_boot, &installation_id)
            .await
        {
            LoginStepOutcome::Prompt {
                attempt_id,
                style,
                message,
            } => {
                ctx.active_login_attempt_id = Some(attempt_id.clone());
                let prompt = LoginPrompt {
                    attempt_id,
                    installation_id,
                    os_name,
                    os_user: req.os_user,
                    style,
                    message,
                };
                SessionOutcome {
                    responses: vec![Envelope::new("login_prompt", &env.request_id, now, &prompt).unwrap()],
                    effect: SessionEffect::None,
                }
            }
            LoginStepOutcome::Succeeded {
                attempt_id,
                lock_state,
                message,
                ..
            } => {
                ctx.active_login_attempt_id = None;
                let res = LoginResult {
                    attempt_id,
                    succeeded: true,
                    lock_state,
                    message,
                };
                SessionOutcome {
                    responses: vec![Envelope::new("login_result", &env.request_id, now, &res).unwrap()],
                    effect: SessionEffect::None,
                }
            }
            LoginStepOutcome::Failed { code, message, .. } => {
                ctx.active_login_attempt_id = None;
                self.err_outcome(&env.request_id, code, message)
            }
        }
    }

    async fn handle_login_response(&self, ctx: &mut SessionContext, env: Envelope) -> SessionOutcome {
        let now = self.now_ms();
        if let Err((code, msg)) = self.check_grant(ctx, Grant::OsLogin) {
            return self.err_outcome(&env.request_id, code, msg);
        }
        let Ok(resp) = env.parse_payload::<LoginResponse>() else {
            return self.err_outcome(&env.request_id, ErrorCode::LoginFailed, "Malformed login_response.");
        };
        if ctx.active_login_attempt_id.as_deref() != Some(&resp.attempt_id) {
            return self.err_outcome(&env.request_id, ErrorCode::LoginFailed, "No active login attempt matching attempt_id.");
        }

        // Sensitive response is passed directly to the OS backend and never logged or stored.
        let step = self.login.submit_response(&resp.attempt_id, &resp.response).await;
        let (installation_id, os_name) = {
            let s = self.store.lock().unwrap();
            (s.installation_id().to_string(), s.config.os_name.clone())
        };
        match step {
            LoginStepOutcome::Prompt {
                attempt_id,
                style,
                message,
            } => {
                let prompt = LoginPrompt {
                    attempt_id,
                    installation_id,
                    os_name,
                    os_user: self.login.active_session_user().unwrap_or_default(),
                    style,
                    message,
                };
                SessionOutcome {
                    responses: vec![Envelope::new("login_prompt", &env.request_id, now, &prompt).unwrap()],
                    effect: SessionEffect::None,
                }
            }
            LoginStepOutcome::Succeeded {
                attempt_id,
                lock_state,
                message,
                ..
            } => {
                ctx.active_login_attempt_id = None;
                let res = LoginResult {
                    attempt_id,
                    succeeded: true,
                    lock_state,
                    message,
                };
                SessionOutcome {
                    responses: vec![Envelope::new("login_result", &env.request_id, now, &res).unwrap()],
                    effect: SessionEffect::None,
                }
            }
            LoginStepOutcome::Failed { code, message, .. } => {
                ctx.active_login_attempt_id = None;
                self.err_outcome(&env.request_id, code, message)
            }
        }
    }

    async fn handle_login_cancel(&self, ctx: &mut SessionContext, env: Envelope) -> SessionOutcome {
        let now = self.now_ms();
        let Ok(req) = env.parse_payload::<LoginCancel>() else {
            return self.err_outcome(&env.request_id, ErrorCode::LoginCancelled, "Malformed login_cancel.");
        };
        ctx.active_login_attempt_id = None;
        let _ = self.login.cancel(&req.attempt_id).await;
        let res = LoginResult {
            attempt_id: req.attempt_id,
            succeeded: false,
            lock_state: self.login.current_lock_state(),
            message: "Login cancelled by client.".to_string(),
        };
        SessionOutcome {
            responses: vec![Envelope::new("login_result", &env.request_id, now, &res).unwrap()],
            effect: SessionEffect::None,
        }
    }

    async fn handle_boot_targets_request(&self, ctx: &mut SessionContext, env: Envelope) -> SessionOutcome {
        let now = self.now_ms();
        if let Err((code, msg)) = self.check_grant(ctx, Grant::Status) {
            return self.err_outcome(&env.request_id, code, msg);
        }
        let resp = self.sbm.list_targets();
        SessionOutcome {
            responses: vec![Envelope::new("boot_targets_response", &env.request_id, now, &resp).unwrap()],
            effect: SessionEffect::None,
        }
    }

    async fn handle_boot_stage_request(&self, ctx: &mut SessionContext, env: Envelope) -> SessionOutcome {
        let now = self.now_ms();
        if let Err((code, msg)) = self.check_grant(ctx, Grant::BootSelect) {
            return self.err_outcome(&env.request_id, code, msg);
        }
        let Ok(req) = env.parse_payload::<BootStageRequest>() else {
            return self.err_outcome(&env.request_id, ErrorCode::BootTargetNotAllowed, "Malformed boot_stage_request.");
        };
        if !req.confirmed {
            return self.err_outcome(
                &env.request_id,
                ErrorCode::PermissionDenied,
                "Explicit confirmation is required before staging a one-time boot selection.",
            );
        }
        match self.sbm.stage_target(&req.target_id) {
            Ok(resp) => SessionOutcome {
                responses: vec![Envelope::new("boot_stage_response", &env.request_id, now, &resp).unwrap()],
                effect: SessionEffect::None,
            },
            Err((code, msg)) => self.err_outcome(&env.request_id, code, msg),
        }
    }

    async fn handle_boot_cancel_request(&self, ctx: &mut SessionContext, env: Envelope) -> SessionOutcome {
        let now = self.now_ms();
        if let Err((code, msg)) = self.check_grant(ctx, Grant::BootSelect) {
            return self.err_outcome(&env.request_id, code, msg);
        }
        let Ok(req) = env.parse_payload::<BootCancelRequest>() else {
            return self.err_outcome(&env.request_id, ErrorCode::BootTargetNotAllowed, "Malformed boot_cancel_request.");
        };
        match self.sbm.cancel_staged(&req.attempt_id) {
            Ok(resp) => SessionOutcome {
                responses: vec![Envelope::new("boot_cancel_response", &env.request_id, now, &resp).unwrap()],
                effect: SessionEffect::None,
            },
            Err((code, msg)) => self.err_outcome(&env.request_id, code, msg),
        }
    }

    async fn handle_restart_request(&self, ctx: &mut SessionContext, env: Envelope) -> SessionOutcome {
        let now = self.now_ms();
        if let Err((code, msg)) = self.check_grant(ctx, Grant::Restart) {
            return self.err_outcome(&env.request_id, code, msg);
        }
        let Ok(req) = env.parse_payload::<RestartRequest>() else {
            return self.err_outcome(&env.request_id, ErrorCode::PermissionDenied, "Malformed restart_request.");
        };
        if !req.confirmed {
            return self.err_outcome(
                &env.request_id,
                ErrorCode::PermissionDenied,
                "Explicit confirmation is required before restarting.",
            );
        }
        match self.sbm.request_restart(req.attempt_id.as_deref()) {
            Ok(resp) => SessionOutcome {
                responses: vec![Envelope::new("restart_response", &env.request_id, now, &resp).unwrap()],
                effect: SessionEffect::None,
            },
            Err((code, msg)) => self.err_outcome(&env.request_id, code, msg),
        }
    }

    /// Called when a client disconnects: cancels any pending login attempt, releases held inputs,
    /// stops the on-demand media worker, and leaves any already-staged SBM boot target intact!
    pub async fn handle_disconnect(&self, ctx: &mut SessionContext, reason: &str) {
        if let Some(attempt_id) = ctx.active_login_attempt_id.take() {
            let _ = self.login.cancel(&attempt_id).await;
        }
        if ctx.active_media_session_id.take().is_some() {
            let sid = ctx.session_id().unwrap_or("unknown").to_string();
            let _ = self.media.forward_input(&sid, InputEvent::ReleaseAll).await;
            self.media.stop_worker(&sid, reason).await;
        }
        ctx.media_input_granted = false;
    }
}
