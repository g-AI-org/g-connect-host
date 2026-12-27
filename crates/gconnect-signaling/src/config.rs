use serde::{Deserialize, Serialize};
use webrtc::ice_transport::ice_server::RTCIceServer;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignalingConfig {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub secure: bool,
    pub key: String,
}

impl Default for SignalingConfig {
    fn default() -> Self {
        Self {
            host: "0.peerjs.com".to_string(),
            port: 443,
            path: "/".to_string(),
            secure: true,
            key: "peerjs".to_string(),
        }
    }
}

impl SignalingConfig {
    pub fn local(port: u16) -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port,
            path: "/".to_string(),
            secure: false,
            key: "peerjs".to_string(),
        }
    }

    pub fn websocket_url(&self, peer_id: &str, token: &str) -> String {
        let scheme = if self.secure { "wss" } else { "ws" };
        let clean_path = self.path.trim_end_matches('/');
        format!(
            "{scheme}://{}:{}{clean_path}/peerjs?key={}&id={}&token={}",
            self.host, self.port, self.key, peer_id, token
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IceServerConfig {
    pub urls: Vec<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub credential: Option<String>,
}

impl IceServerConfig {
    pub fn default_stun() -> Vec<Self> {
        vec![
            Self {
                urls: vec!["stun:stun.l.google.com:19302".to_string()],
                username: None,
                credential: None,
            },
            Self {
                urls: vec!["stun:stun1.l.google.com:19302".to_string()],
                username: None,
                credential: None,
            },
        ]
    }

    pub fn to_rtc(&self) -> RTCIceServer {
        RTCIceServer {
            urls: self.urls.clone(),
            username: self.username.clone().unwrap_or_default(),
            credential: self.credential.clone().unwrap_or_default(),
        }
    }

    /// Returns a diagnostic copy with credentials stripped so logs/reports never leak secrets.
    pub fn redacted_urls(&self) -> Vec<String> {
        self.urls.clone()
    }
}
