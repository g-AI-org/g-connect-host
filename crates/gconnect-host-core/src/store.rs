use anyhow::Context;
use gconnect_protocol::crypto::{StoredKeypair, constant_time_eq_str};
use gconnect_protocol::{Clock, Grant, IdentityKeypair, PublicIdentity, random_nonce_b64url};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrolledClient {
    pub client_id: String,
    pub name: String,
    pub public_key_b64url: String,
    pub grants: BTreeSet<Grant>,
    pub grant_revision: u64,
    pub revoked: bool,
    pub enrolled_at_ms: u64,
}

impl EnrolledClient {
    pub fn public_identity(&self) -> PublicIdentity {
        PublicIdentity {
            id: self.client_id.clone(),
            public_key_b64url: self.public_key_b64url.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingPairingToken {
    pub token: String,
    pub grants: BTreeSet<Grant>,
    pub expires_at_ms: u64,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostIdentityConfig {
    pub machine_id: String,
    pub machine_name: String,
    pub os_id: String,
    pub os_name: String,
    pub routing_peer_id: String,
    pub keypair: StoredKeypair,
    pub global_grant_revision: u64,
    pub local_auto_login_users: BTreeSet<String>,
    pub clients: BTreeMap<String, EnrolledClient>,
    #[serde(default)]
    pub pending_pairing: Option<PendingPairingToken>,
}

pub struct HostStore {
    path: Option<PathBuf>,
    pub config: HostIdentityConfig,
    keypair: IdentityKeypair,
}

impl HostStore {
    pub fn initialize_new(
        path: Option<PathBuf>,
        machine_name: impl Into<String>,
        os_id: impl Into<String>,
        os_name: impl Into<String>,
        existing_machine_id: Option<String>,
    ) -> anyhow::Result<Self> {
        let keypair = IdentityKeypair::generate("inst");
        let machine_id = existing_machine_id.unwrap_or_else(|| {
            let mut b = [0u8; 8];
            OsRng.fill_bytes(&mut b);
            format!("mach_{}", hex::encode(b))
        });
        let mut peer_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut peer_bytes);
        let routing_peer_id = format!("gc-{}", hex::encode(peer_bytes));

        let config = HostIdentityConfig {
            machine_id,
            machine_name: machine_name.into(),
            os_id: os_id.into(),
            os_name: os_name.into(),
            routing_peer_id,
            keypair: keypair.to_stored(),
            global_grant_revision: 1,
            local_auto_login_users: BTreeSet::new(),
            clients: BTreeMap::new(),
            pending_pairing: None,
        };
        let store = Self {
            path,
            config,
            keypair,
        };
        store.save()?;
        Ok(store)
    }

    pub fn from_config(config: HostIdentityConfig, path: Option<PathBuf>) -> anyhow::Result<Self> {
        let keypair = IdentityKeypair::from_stored(&config.keypair)?;
        Ok(Self {
            path,
            config,
            keypair,
        })
    }

    /// Loads a synthetic fixture configuration whose installation ID is fixed by external test vectors.
    pub fn from_synthetic_fixture(config: HostIdentityConfig) -> anyhow::Result<Self> {
        let raw = gconnect_protocol::decode_base64url(&config.keypair.private_scalar_b64url)?;
        let keypair = IdentityKeypair::from_scalar_bytes(&config.keypair.prefix, &raw)?;
        Ok(Self {
            path: None,
            config,
            keypair,
        })
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading host store {}", path.display()))?;
        let config: HostIdentityConfig = serde_json::from_str(&raw)?;
        Self::from_config(config, Some(path.to_path_buf()))
    }

    pub fn save(&self) -> anyhow::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let json = serde_json::to_string_pretty(&self.config)?;
        std::fs::write(&tmp, json)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn keypair(&self) -> &IdentityKeypair {
        &self.keypair
    }

    pub fn installation_id(&self) -> &str {
        &self.config.keypair.id
    }

    pub fn routing_peer_id(&self) -> &str {
        &self.config.routing_peer_id
    }

    /// Creates a single-use local pairing token (also serves as local recovery if all owner devices are lost).
    pub fn issue_local_pairing_token(
        &mut self,
        label: impl Into<String>,
        grants: BTreeSet<Grant>,
        ttl_ms: u64,
        clock: &dyn Clock,
    ) -> anyhow::Result<PendingPairingToken> {
        let token = PendingPairingToken {
            token: random_nonce_b64url(),
            grants,
            expires_at_ms: clock.now_ms().saturating_add(ttl_ms),
            label: label.into(),
        };
        self.config.pending_pairing = Some(token.clone());
        self.save()?;
        Ok(token)
    }

    pub fn consume_pairing_token(
        &mut self,
        presented_token: &str,
        client_id: &str,
        client_public_key_b64url: &str,
        client_name: &str,
        clock: &dyn Clock,
    ) -> Result<EnrolledClient, &'static str> {
        let pending = self
            .config
            .pending_pairing
            .as_ref()
            .ok_or("no active pairing token")?;
        if clock.now_ms() >= pending.expires_at_ms {
            self.config.pending_pairing = None;
            let _ = self.save();
            return Err("pairing token expired");
        }
        if !constant_time_eq_str(&pending.token, presented_token) {
            return Err("invalid pairing token");
        }
        let pub_id = PublicIdentity {
            id: client_id.to_string(),
            public_key_b64url: client_public_key_b64url.to_string(),
        };
        pub_id
            .verify_id_prefix("dev")
            .map_err(|_| "client_id does not match public key")?;

        let grants = pending.grants.clone();
        self.config.pending_pairing = None;
        self.config.global_grant_revision = self.config.global_grant_revision.saturating_add(1);
        let client = EnrolledClient {
            client_id: client_id.to_string(),
            name: client_name.to_string(),
            public_key_b64url: client_public_key_b64url.to_string(),
            grants,
            grant_revision: self.config.global_grant_revision,
            revoked: false,
            enrolled_at_ms: clock.now_ms(),
        };
        self.config.clients.insert(client_id.to_string(), client.clone());
        let _ = self.save();
        Ok(client)
    }

    pub fn enroll_client(
        &mut self,
        client_id: impl Into<String>,
        name: impl Into<String>,
        public_key_b64url: impl Into<String>,
        grants: BTreeSet<Grant>,
        clock: &dyn Clock,
    ) -> anyhow::Result<EnrolledClient> {
        let client_id = client_id.into();
        let public_key_b64url = public_key_b64url.into();
        self.config.global_grant_revision = self.config.global_grant_revision.saturating_add(1);
        let client = EnrolledClient {
            client_id: client_id.clone(),
            name: name.into(),
            public_key_b64url,
            grants,
            grant_revision: self.config.global_grant_revision,
            revoked: false,
            enrolled_at_ms: clock.now_ms(),
        };
        self.config.clients.insert(client_id, client.clone());
        self.save()?;
        Ok(client)
    }

    pub fn apply_grant_update(
        &mut self,
        target_client_id: &str,
        target_public_key_b64url: Option<&str>,
        target_name: Option<&str>,
        new_revision: u64,
        grants: BTreeSet<Grant>,
        revoke: bool,
        clock: &dyn Clock,
    ) -> Result<EnrolledClient, &'static str> {
        if let Some(existing) = self.config.clients.get_mut(target_client_id) {
            if new_revision <= existing.grant_revision {
                return Err("stale_grant_revision");
            }
            existing.grant_revision = new_revision;
            existing.revoked = revoke;
            existing.grants = if revoke { BTreeSet::new() } else { grants };
            let updated = existing.clone();
            if new_revision > self.config.global_grant_revision {
                self.config.global_grant_revision = new_revision;
            }
            let _ = self.save();
            Ok(updated)
        } else {
            if new_revision <= self.config.global_grant_revision {
                return Err("stale_grant_revision");
            }
            let pub_key = target_public_key_b64url.ok_or("missing public key for new device")?;
            let pub_id = PublicIdentity {
                id: target_client_id.to_string(),
                public_key_b64url: pub_key.to_string(),
            };
            pub_id
                .verify_id_prefix("dev")
                .map_err(|_| "invalid client public key")?;
            let client = EnrolledClient {
                client_id: target_client_id.to_string(),
                name: target_name.unwrap_or("Enrolled Device").to_string(),
                public_key_b64url: pub_key.to_string(),
                grants: if revoke { BTreeSet::new() } else { grants },
                grant_revision: new_revision,
                revoked: revoke,
                enrolled_at_ms: clock.now_ms(),
            };
            self.config.global_grant_revision = new_revision;
            self.config
                .clients
                .insert(target_client_id.to_string(), client.clone());
            let _ = self.save();
            Ok(client)
        }
    }

    pub fn revoke_client(&mut self, client_id: &str) -> anyhow::Result<bool> {
        if let Some(c) = self.config.clients.get_mut(client_id) {
            self.config.global_grant_revision = self.config.global_grant_revision.saturating_add(1);
            c.revoked = true;
            c.grants.clear();
            c.grant_revision = self.config.global_grant_revision;
            self.save()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}
