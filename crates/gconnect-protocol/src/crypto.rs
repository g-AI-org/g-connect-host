use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid base64url encoding")]
    InvalidBase64,
    #[error("invalid P-256 public key")]
    InvalidPublicKey,
    #[error("invalid P-256 private key")]
    InvalidPrivateKey,
    #[error("invalid P-256 signature")]
    InvalidSignature,
    #[error("signature verification failed")]
    VerificationFailed,
    #[error("invalid DTLS fingerprint format")]
    InvalidDtlsFingerprint,
}

pub fn encode_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode_base64url(s: &str) -> Result<Vec<u8>, CryptoError> {
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| CryptoError::InvalidBase64)
}

pub fn random_nonce_b64url() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    encode_base64url(&bytes)
}

pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    bool::from(ab.ct_eq(bb))
}

/// Normalizes a SHA-256 DTLS certificate fingerprint to uppercase colon-separated hex
/// (32 bytes = 64 hex chars + 31 colons = 95 chars).
pub fn normalize_dtls_fingerprint(raw: &str) -> Result<String, CryptoError> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("sha-256 ")
        .or_else(|| trimmed.strip_prefix("SHA-256 "))
        .unwrap_or(trimmed);
    let hex_only: String = stripped
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    if hex_only.len() != 64 || !hex_only.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CryptoError::InvalidDtlsFingerprint);
    }
    let upper = hex_only.to_ascii_uppercase();
    let mut out = String::with_capacity(95);
    for (i, chunk) in upper.as_bytes().chunks(2).enumerate() {
        if i > 0 {
            out.push(':');
        }
        out.push(chunk[0] as char);
        out.push(chunk[1] as char);
    }
    Ok(out)
}

/// Derives a stable identifier (`dev_<32hex>` or `inst_<32hex>`) from an uncompressed 65-byte P-256 public key.
pub fn derive_id(prefix: &str, public_key_sec1: &[u8]) -> String {
    let digest = Sha256::digest(public_key_sec1);
    format!("{prefix}_{}", hex::encode(&digest[..16]))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicIdentity {
    pub id: String,
    pub public_key_b64url: String,
}

impl PublicIdentity {
    pub fn verifying_key(&self) -> Result<VerifyingKey, CryptoError> {
        let bytes = decode_base64url(&self.public_key_b64url)?;
        if bytes.len() != 65 || bytes[0] != 0x04 {
            return Err(CryptoError::InvalidPublicKey);
        }
        VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| CryptoError::InvalidPublicKey)
    }

    pub fn verify_id_prefix(&self, prefix: &str) -> Result<(), CryptoError> {
        let bytes = decode_base64url(&self.public_key_b64url)?;
        if bytes.len() != 65 || bytes[0] != 0x04 {
            return Err(CryptoError::InvalidPublicKey);
        }
        let expected = derive_id(prefix, &bytes);
        if constant_time_eq_str(&self.id, &expected) {
            Ok(())
        } else {
            Err(CryptoError::InvalidPublicKey)
        }
    }

    pub fn verify_signature(&self, message: &[u8], signature_b64url: &str) -> Result<(), CryptoError> {
        let vk = self.verifying_key()?;
        let sig_bytes = decode_base64url(signature_b64url)?;
        if sig_bytes.len() != 64 {
            return Err(CryptoError::InvalidSignature);
        }
        let sig = Signature::from_slice(&sig_bytes).map_err(|_| CryptoError::InvalidSignature)?;
        vk.verify(message, &sig)
            .map_err(|_| CryptoError::VerificationFailed)
    }
}

#[derive(Clone)]
pub struct IdentityKeypair {
    prefix: String,
    signing_key: SigningKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredKeypair {
    pub prefix: String,
    pub id: String,
    pub public_key_b64url: String,
    pub private_scalar_b64url: String,
}

impl IdentityKeypair {
    pub fn generate(prefix: &str) -> Self {
        let signing_key = SigningKey::random(&mut OsRng);
        Self {
            prefix: prefix.to_string(),
            signing_key,
        }
    }

    pub fn from_scalar_bytes(prefix: &str, bytes: &[u8]) -> Result<Self, CryptoError> {
        let signing_key = SigningKey::from_slice(bytes).map_err(|_| CryptoError::InvalidPrivateKey)?;
        Ok(Self {
            prefix: prefix.to_string(),
            signing_key,
        })
    }

    pub fn from_stored(stored: &StoredKeypair) -> Result<Self, CryptoError> {
        let raw = decode_base64url(&stored.private_scalar_b64url)?;
        let kp = Self::from_scalar_bytes(&stored.prefix, &raw)?;
        if !constant_time_eq_str(&kp.id(), &stored.id) {
            return Err(CryptoError::InvalidPrivateKey);
        }
        Ok(kp)
    }

    pub fn to_stored(&self) -> StoredKeypair {
        StoredKeypair {
            prefix: self.prefix.clone(),
            id: self.id(),
            public_key_b64url: self.public_key_b64url(),
            private_scalar_b64url: encode_base64url(&self.signing_key.to_bytes()),
        }
    }

    pub fn public_key_sec1(&self) -> Vec<u8> {
        self.signing_key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    }

    pub fn public_key_b64url(&self) -> String {
        encode_base64url(&self.public_key_sec1())
    }

    pub fn id(&self) -> String {
        derive_id(&self.prefix, &self.public_key_sec1())
    }

    pub fn public_identity(&self) -> PublicIdentity {
        PublicIdentity {
            id: self.id(),
            public_key_b64url: self.public_key_b64url(),
        }
    }

    /// Signs a message and returns base64url-encoded 64-byte IEEE P1363 `(r || s)` signature.
    pub fn sign_b64url(&self, message: &[u8]) -> String {
        let sig: Signature = self.signing_key.sign(message);
        encode_base64url(&sig.to_bytes())
    }
}

/// Canonical authentication transcript binding peer identities directly to WebRTC DTLS fingerprints.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthTranscript {
    pub role: String,
    pub session_id: String,
    pub client_id: String,
    pub host_id: String,
    pub client_nonce: String,
    pub host_nonce: String,
    pub client_dtls_fp: String,
    pub host_dtls_fp: String,
}

impl AuthTranscript {
    pub fn canonical_string(&self) -> Result<String, CryptoError> {
        let c_fp = normalize_dtls_fingerprint(&self.client_dtls_fp)?;
        let h_fp = normalize_dtls_fingerprint(&self.host_dtls_fp)?;
        Ok(format!(
            "g-connect/v1/auth\nrole={}\nsession_id={}\nclient_id={}\nhost_id={}\nclient_nonce={}\nhost_nonce={}\nclient_dtls_fp={}\nhost_dtls_fp={}",
            self.role,
            self.session_id,
            self.client_id,
            self.host_id,
            self.client_nonce,
            self.host_nonce,
            c_fp,
            h_fp,
        ))
    }

    pub fn sign(&self, kp: &IdentityKeypair) -> Result<String, CryptoError> {
        let msg = self.canonical_string()?;
        Ok(kp.sign_b64url(msg.as_bytes()))
    }

    pub fn verify(&self, pub_id: &PublicIdentity, signature_b64url: &str) -> Result<(), CryptoError> {
        let msg = self.canonical_string()?;
        pub_id.verify_signature(msg.as_bytes(), signature_b64url)
    }
}

/// Canonical transcript binding an on-demand media worker's WebRTC DTLS transport to a verified control session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaBindTranscript {
    pub session_id: String,
    pub media_session_id: String,
    pub installation_id: String,
    pub boot_id: String,
    pub daemon_instance_id: String,
    pub worker_dtls_fp: String,
    pub client_dtls_fp: String,
}

impl MediaBindTranscript {
    pub fn canonical_string(&self) -> Result<String, CryptoError> {
        let w_fp = normalize_dtls_fingerprint(&self.worker_dtls_fp)?;
        let c_fp = normalize_dtls_fingerprint(&self.client_dtls_fp)?;
        Ok(format!(
            "g-connect/v1/media-bind\nsession_id={}\nmedia_session_id={}\ninstallation_id={}\nboot_id={}\ndaemon_instance_id={}\nworker_dtls_fp={}\nclient_dtls_fp={}",
            self.session_id,
            self.media_session_id,
            self.installation_id,
            self.boot_id,
            self.daemon_instance_id,
            w_fp,
            c_fp,
        ))
    }

    pub fn sign(&self, kp: &IdentityKeypair) -> Result<String, CryptoError> {
        let msg = self.canonical_string()?;
        Ok(kp.sign_b64url(msg.as_bytes()))
    }

    pub fn verify(&self, pub_id: &PublicIdentity, signature_b64url: &str) -> Result<(), CryptoError> {
        let msg = self.canonical_string()?;
        pub_id.verify_signature(msg.as_bytes(), signature_b64url)
    }
}
