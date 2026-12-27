use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use crate::INVITATION_TTL_MS;
use crate::clock::Clock;
use crate::crypto::{constant_time_eq_str, encode_base64url};
use crate::messages::ErrorCode;

const MAX_FAILED_ATTEMPTS: u32 = 5;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GuestInvitationMode {
    ShortCode,
    PrefilledLink,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestInvitation {
    pub invitation_id: String,
    pub routing_peer_id: String,
    /// Separated from routing hint; never logged.
    pub proof_secret: String,
    pub mode: GuestInvitationMode,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub consumed: bool,
    pub consumed_by_session: Option<String>,
    pub failed_attempts: u32,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GuestJoinError {
    #[error("invitation not found or invalid")]
    Invalid,
    #[error("invitation expired")]
    Expired,
    #[error("invitation already consumed")]
    Consumed,
    #[error("too many failed invitation attempts")]
    RateLimited,
}

impl GuestJoinError {
    pub fn error_code(&self) -> ErrorCode {
        match self {
            GuestJoinError::Invalid => ErrorCode::InvitationInvalid,
            GuestJoinError::Expired => ErrorCode::InvitationExpired,
            GuestJoinError::Consumed => ErrorCode::InvitationConsumed,
            GuestJoinError::RateLimited => ErrorCode::InvitationRateLimited,
        }
    }
}

/// Manages single-use, in-memory 2-minute guest invitations with atomic consumption and rate limits.
pub struct GuestInvitationManager {
    active: Option<GuestInvitation>,
}

impl Default for GuestInvitationManager {
    fn default() -> Self {
        Self::new()
    }
}

impl GuestInvitationManager {
    pub fn new() -> Self {
        Self { active: None }
    }

    pub fn issue(
        &mut self,
        routing_peer_id: impl Into<String>,
        mode: GuestInvitationMode,
        clock: &dyn Clock,
    ) -> GuestInvitation {
        let now = clock.now_ms();
        let mut id_bytes = [0u8; 8];
        OsRng.fill_bytes(&mut id_bytes);
        let invitation_id = format!("inv_{}", hex::encode(id_bytes));

        let proof_secret = match mode {
            GuestInvitationMode::PrefilledLink => {
                let mut secret = [0u8; 32];
                OsRng.fill_bytes(&mut secret);
                encode_base64url(&secret)
            }
            GuestInvitationMode::ShortCode => generate_short_code(),
        };

        let inv = GuestInvitation {
            invitation_id,
            routing_peer_id: routing_peer_id.into(),
            proof_secret,
            mode,
            created_at_ms: now,
            expires_at_ms: now.saturating_add(INVITATION_TTL_MS),
            consumed: false,
            consumed_by_session: None,
            failed_attempts: 0,
        };
        self.active = Some(inv.clone());
        inv
    }

    pub fn active(&self) -> Option<&GuestInvitation> {
        self.active.as_ref()
    }

    pub fn revoke(&mut self) {
        self.active = None;
    }

    /// Verifies and atomically consumes the active invitation so at most one guest can ever win a race.
    pub fn consume(
        &mut self,
        invitation_id: &str,
        proof_secret: &str,
        session_id: &str,
        clock: &dyn Clock,
    ) -> Result<String, GuestJoinError> {
        let inv = self.active.as_mut().ok_or(GuestJoinError::Invalid)?;
        if inv.consumed {
            return Err(GuestJoinError::Consumed);
        }
        if clock.now_ms() >= inv.expires_at_ms {
            return Err(GuestJoinError::Expired);
        }
        if inv.failed_attempts >= MAX_FAILED_ATTEMPTS {
            return Err(GuestJoinError::RateLimited);
        }
        let id_ok = constant_time_eq_str(&inv.invitation_id, invitation_id);
        let secret_ok = constant_time_eq_str(&inv.proof_secret, proof_secret);
        if !id_ok || !secret_ok {
            inv.failed_attempts = inv.failed_attempts.saturating_add(1);
            if inv.failed_attempts >= MAX_FAILED_ATTEMPTS {
                return Err(GuestJoinError::RateLimited);
            }
            return Err(GuestJoinError::Invalid);
        }

        // Atomic single-use consumption BEFORE granting access.
        inv.consumed = true;
        inv.consumed_by_session = Some(session_id.to_string());
        Ok(verification_code(session_id, &inv.invitation_id))
    }
}

fn generate_short_code() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut raw = [0u8; 8];
    OsRng.fill_bytes(&mut raw);
    let mut s = String::with_capacity(9);
    for (i, b) in raw.iter().enumerate() {
        if i == 4 {
            s.push('-');
        }
        s.push(ALPHABET[(*b as usize) % ALPHABET.len()] as char);
    }
    s
}

/// Short human-checkable verification digits derived from session + invitation IDs (contains no secret).
pub fn verification_code(session_id: &str, invitation_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"g-connect/v1/guest-sas:");
    h.update(session_id.as_bytes());
    h.update(b":");
    h.update(invitation_id.as_bytes());
    let d = h.finalize();
    let num = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) % 1_000_000;
    format!("{:03}-{:03}", num / 1000, num % 1000)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedInvitationLink {
    pub peer_id: String,
    pub invitation_id: String,
    pub proof_secret: String,
}

fn is_valid_peer_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_link_secret(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_private_host(host: &str) -> bool {
    let h = host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") || h == "::1" || h.starts_with("127.") {
        return true;
    }
    if h.starts_with("10.") || h.starts_with("192.168.") || h.starts_with("169.254.") {
        return true;
    }
    if let Some(rest) = h.strip_prefix("172.") {
        if let Some(second) = rest.split('.').next().and_then(|n| n.parse::<u8>().ok()) {
            if (16..=31).contains(&second) {
                return true;
            }
        }
    }
    h.starts_with("fc") || h.starts_with("fd") || h.starts_with("fe80:")
}

fn is_usable_origin(url: &Url) -> bool {
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    match url.scheme() {
        "https" => true,
        "http" => url.host_str().map(is_private_host).unwrap_or(false),
        _ => false,
    }
}

/// Builds a guest invitation URL with the high-entropy secret strictly in the `#fragment`.
pub fn create_invitation_url(
    base_url: &str,
    peer_id: &str,
    invitation_id: &str,
    proof_secret: &str,
) -> Result<String, &'static str> {
    if !is_valid_peer_id(peer_id) || !is_valid_peer_id(invitation_id) || !is_valid_link_secret(proof_secret) {
        return Err("invalid invitation parameters");
    }
    let mut url = Url::parse(base_url).map_err(|_| "invalid base URL")?;
    if !is_usable_origin(&url) {
        return Err("invitation URL must use HTTPS (or HTTP on a private LAN)");
    }
    url.set_query(None);
    let fragment = format!("v=1&peer={peer_id}&inv={invitation_id}&join={proof_secret}");
    url.set_fragment(Some(&fragment));
    Ok(url.to_string())
}

/// Parses a prefilled guest invitation link, rejecting secrets placed in query strings or insecure origins.
pub fn parse_invitation_url(raw: &str) -> Option<ParsedInvitationLink> {
    if raw.len() > 2048 {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    if !is_usable_origin(&url) || url.query().is_some() {
        return None;
    }
    let fragment = url.fragment()?;
    let mut v = None;
    let mut peer = None;
    let mut inv = None;
    let mut join = None;
    let mut count = 0usize;
    for (k, val) in url::form_urlencoded::parse(fragment.as_bytes()) {
        count += 1;
        match k.as_ref() {
            "v" => v = Some(val.into_owned()),
            "peer" => peer = Some(val.into_owned()),
            "inv" => inv = Some(val.into_owned()),
            "join" => join = Some(val.into_owned()),
            _ => return None,
        }
    }
    if count != 4 || v.as_deref() != Some("1") {
        return None;
    }
    let peer_id = peer?;
    let invitation_id = inv?;
    let proof_secret = join?;
    if !is_valid_peer_id(&peer_id)
        || !is_valid_peer_id(&invitation_id)
        || !is_valid_link_secret(&proof_secret)
    {
        return None;
    }
    Some(ParsedInvitationLink {
        peer_id,
        invitation_id,
        proof_secret,
    })
}
