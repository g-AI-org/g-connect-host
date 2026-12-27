pub mod clock;
pub mod crypto;
pub mod guest;
pub mod messages;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_CONTROL_FRAME_BYTES: usize = 65_536;
pub const INVITATION_TTL_MS: u64 = 120_000;
pub const LOGIN_REQUEST_MAX_TTL_MS: u64 = 120_000;

pub use clock::{Clock, ManualClock, SystemClock};
pub use crypto::{
    AuthTranscript, IdentityKeypair, MediaBindTranscript, PublicIdentity, decode_base64url,
    derive_id, encode_base64url, normalize_dtls_fingerprint, random_nonce_b64url,
};
pub use guest::{
    GuestInvitation, GuestInvitationManager, GuestInvitationMode, GuestJoinError,
    ParsedInvitationLink, create_invitation_url, parse_invitation_url,
};
pub use messages::*;
