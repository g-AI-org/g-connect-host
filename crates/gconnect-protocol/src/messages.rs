use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

use crate::PROTOCOL_VERSION;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Grant {
    Status,
    View,
    Input,
    OsLogin,
    AutoLogin,
    Enroll,
    BootSelect,
    Restart,
}

impl Grant {
    pub fn owner_default() -> BTreeSet<Grant> {
        BTreeSet::from([
            Grant::Status,
            Grant::View,
            Grant::Input,
            Grant::OsLogin,
            Grant::Enroll,
            Grant::BootSelect,
            Grant::Restart,
        ])
    }

    pub fn is_allowed_for_guest(self) -> bool {
        matches!(self, Grant::View | Grant::Input)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LockState {
    Unlocked,
    LockedGreeter,
    LockedSession,
    Recovery,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    UnsupportedProtocolVersion,
    Unauthenticated,
    UnknownClient,
    InvalidSignature,
    ChannelBindingMismatch,
    HostIdentityChanged,
    ClientRevoked,
    StaleGrantRevision,
    PermissionDenied,
    DuplicateRequest,
    StaleBootId,
    DaemonRestarted,
    InvitationInvalid,
    InvitationExpired,
    InvitationConsumed,
    InvitationRateLimited,
    GuestDeclined,
    SessionLocked,
    LocalLoginPreempted,
    AutoLoginDisabled,
    LoginFailed,
    LoginCancelled,
    CapabilityUnavailable,
    BootTargetNotAllowed,
    RestartInhibited,
    BootMismatch,
    SignalingUnavailable,
    RelayRequired,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Capabilities {
    pub desktop_view: bool,
    pub desktop_input: bool,
    pub os_login: bool,
    pub auto_login: bool,
    pub sbm_boot_select: bool,
    pub graceful_restart: bool,
    pub vaapi_h264: bool,
}

impl Default for Capabilities {
    fn default() -> Self {
        Self {
            desktop_view: true,
            desktop_input: true,
            os_login: false,
            auto_login: false,
            sbm_boot_select: false,
            graceful_restart: false,
            vaapi_h264: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Envelope {
    pub v: u32,
    #[serde(rename = "type")]
    pub msg_type: String,
    pub request_id: String,
    pub timestamp_ms: u64,
    #[serde(default)]
    pub payload: serde_json::Value,
}

impl Envelope {
    pub fn new<T: Serialize>(
        msg_type: &str,
        request_id: impl Into<String>,
        timestamp_ms: u64,
        payload: &T,
    ) -> Result<Self, serde_json::Error> {
        Ok(Self {
            v: PROTOCOL_VERSION,
            msg_type: msg_type.to_string(),
            request_id: request_id.into(),
            timestamp_ms,
            payload: serde_json::to_value(payload)?,
        })
    }

    pub fn error(
        request_id: impl Into<String>,
        timestamp_ms: u64,
        code: ErrorCode,
        message: impl Into<String>,
    ) -> Self {
        let payload = ErrorPayload {
            code,
            message: message.into(),
            retryable: matches!(
                code,
                ErrorCode::SignalingUnavailable | ErrorCode::RelayRequired | ErrorCode::RestartInhibited
            ),
        };
        Self {
            v: PROTOCOL_VERSION,
            msg_type: "error".to_string(),
            request_id: request_id.into(),
            timestamp_ms,
            payload: serde_json::to_value(payload).unwrap_or_default(),
        }
    }

    pub fn parse_payload<T: for<'de> Deserialize<'de>>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_value(self.payload.clone())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorPayload {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default)]
    pub retryable: bool,
}

// --- Authentication & channel binding ---

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthHello {
    pub client_id: String,
    pub client_nonce: String,
    pub client_dtls_fp: String,
    #[serde(default)]
    pub pairing_token: Option<String>,
    #[serde(default)]
    pub client_public_key_b64url: Option<String>,
    #[serde(default)]
    pub client_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthChallenge {
    pub session_id: String,
    pub host_id: String,
    pub host_public_key_b64url: String,
    pub host_nonce: String,
    pub host_dtls_fp: String,
    pub host_signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthVerify {
    pub session_id: String,
    pub client_signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthOk {
    pub session_id: String,
    pub installation_id: String,
    pub grant_revision: u64,
    pub effective_grants: Vec<Grant>,
}

// --- One-time guest support ---

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuestHello {
    pub invitation_id: String,
    pub proof_secret: String,
    pub guest_label: String,
    pub requested_input: bool,
    pub client_dtls_fp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuestPending {
    pub session_id: String,
    pub verification_code: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuestDecision {
    pub session_id: String,
    pub approved: bool,
    pub granted_view: bool,
    pub granted_input: bool,
    pub reason: String,
}

// --- Boot & host status ---

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct StatusRequest {
    #[serde(default)]
    pub expected_installation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatusResponse {
    pub machine_id: String,
    pub machine_name: String,
    pub installation_id: String,
    pub os_id: String,
    pub os_name: String,
    pub boot_id: String,
    pub daemon_instance_id: String,
    pub lock_state: LockState,
    pub grant_revision: u64,
    pub effective_grants: Vec<Grant>,
    pub capabilities: Capabilities,
    pub active_session_user: Option<String>,
    pub media_worker_running: bool,
    pub staged_boot_target: Option<String>,
}

// --- Grants & enrollment ---

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrantUpdate {
    pub target_client_id: String,
    #[serde(default)]
    pub target_public_key_b64url: Option<String>,
    #[serde(default)]
    pub target_name: Option<String>,
    pub new_revision: u64,
    pub grants: Vec<Grant>,
    #[serde(default)]
    pub revoke: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrantAck {
    pub target_client_id: String,
    pub applied_revision: u64,
    pub revoked: bool,
    pub effective_grants: Vec<Grant>,
}

// --- Desktop media & input ---

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaStart {
    pub boot_id: String,
    pub daemon_instance_id: String,
    pub request_input: bool,
    #[serde(default)]
    pub preferred_engine: Option<String>,
    #[serde(default)]
    pub force_relay: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaOffer {
    pub media_session_id: String,
    pub sdp: String,
    pub worker_dtls_fp: String,
    pub bind_signature: String,
    pub granted_input: bool,
    pub encoder: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaAnswer {
    pub media_session_id: String,
    pub sdp: String,
    pub client_dtls_fp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaCandidate {
    pub media_session_id: String,
    pub candidate: String,
    pub sdp_mid: Option<String>,
    pub sdp_mline_index: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaReady {
    pub media_session_id: String,
    pub transport_path: String,
    pub encoder: String,
    pub width: u32,
    pub height: u32,
    pub granted_input: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaStop {
    #[serde(default)]
    pub media_session_id: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InputEvent {
    PointerMove {
        /// Normalized coordinates in [0.0, 1.0].
        x: f64,
        y: f64,
    },
    PointerButton {
        button: u32,
        pressed: bool,
    },
    PointerScroll {
        dx: f64,
        dy: f64,
    },
    Key {
        /// Linux evdev keycode.
        code: u32,
        pressed: bool,
    },
    ReleaseAll,
}

// --- OS Login (PAM / greeter / session lock) ---

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LoginMode {
    Interactive,
    Automatic,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoginStart {
    pub installation_id: String,
    pub boot_id: String,
    pub os_user: String,
    pub mode: LoginMode,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PromptStyle {
    EchoOff,
    EchoOn,
    Info,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoginPrompt {
    pub attempt_id: String,
    pub installation_id: String,
    pub os_name: String,
    pub os_user: String,
    pub style: PromptStyle,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoginResponse {
    pub attempt_id: String,
    /// Sensitive value: never persisted, never logged, never sent through signaling.
    pub response: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoginCancel {
    pub attempt_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoginResult {
    pub attempt_id: String,
    pub succeeded: bool,
    pub lock_state: LockState,
    pub message: String,
}

// --- Smart Boot Menu one-time OS switch ---

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootTarget {
    pub target_id: String,
    pub label: String,
    pub os_id: String,
    pub is_recovery: bool,
    pub installation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootTargetsResponse {
    pub supported: bool,
    pub targets: Vec<BootTarget>,
    pub staged_target_id: Option<String>,
    pub staged_attempt_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootStageRequest {
    pub target_id: String,
    pub confirmed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootStageResponse {
    pub staged: bool,
    pub target_id: String,
    pub attempt_id: String,
    pub cancellable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootCancelRequest {
    pub attempt_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootCancelResponse {
    pub cancelled: bool,
    pub attempt_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestartRequest {
    pub attempt_id: Option<String>,
    pub confirmed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestartResponse {
    pub initiated: bool,
    pub attempt_id: Option<String>,
    pub inhibitors: Vec<String>,
    pub message: String,
}

// --- Liveness ---

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PingPayload {
    pub seq: u64,
}
