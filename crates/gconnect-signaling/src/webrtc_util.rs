use serde::{Deserialize, Serialize};
use webrtc::ice_transport::ice_candidate_type::RTCIceCandidateType;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::policy::ice_transport_policy::RTCIceTransportPolicy;

use crate::config::IceServerConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebRtcEndpointConfig {
    pub ice_servers: Vec<IceServerConfig>,
    pub force_relay: bool,
}

impl Default for WebRtcEndpointConfig {
    fn default() -> Self {
        Self {
            ice_servers: IceServerConfig::default_stun(),
            force_relay: false,
        }
    }
}

impl WebRtcEndpointConfig {
    pub fn to_rtc_configuration(&self) -> RTCConfiguration {
        RTCConfiguration {
            ice_servers: self.ice_servers.iter().map(IceServerConfig::to_rtc).collect(),
            ice_transport_policy: if self.force_relay {
                RTCIceTransportPolicy::Relay
            } else {
                RTCIceTransportPolicy::All
            },
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SelectedRoute {
    pub path: String,
    pub local_candidate_type: Option<String>,
    pub remote_candidate_type: Option<String>,
}

/// Extracts the SHA-256 DTLS certificate fingerprint (`a=fingerprint:sha-256 ...`) from an SDP string.
pub fn extract_sdp_dtls_fingerprint(sdp: &str) -> Option<String> {
    for line in sdp.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("a=fingerprint:") {
            let mut parts = rest.split_whitespace();
            let alg = parts.next()?;
            let fp = parts.next()?;
            if alg.eq_ignore_ascii_case("sha-256") {
                return Some(fp.to_ascii_uppercase());
            }
        }
    }
    None
}

/// Inspects the ACTUAL selected ICE candidate pair on a live `RTCPeerConnection`, never trusting
/// merely advertised candidates. Reports `"relay"` only when either side's nominated candidate is
/// `RTCIceCandidateType::Relay`, and `"direct"` for host/srflx/prflx pairs.
pub async fn inspect_selected_route(pc: &RTCPeerConnection) -> SelectedRoute {
    let pair = pc
        .sctp()
        .transport()
        .ice_transport()
        .get_selected_candidate_pair()
        .await;

    match pair {
        Some(p) => {
            let local = candidate_type_label(p.local.typ);
            let remote = candidate_type_label(p.remote.typ);
            let path = if p.local.typ == RTCIceCandidateType::Relay
                || p.remote.typ == RTCIceCandidateType::Relay
            {
                "relay".to_string()
            } else {
                "direct".to_string()
            };
            SelectedRoute {
                path,
                local_candidate_type: Some(local.to_string()),
                remote_candidate_type: Some(remote.to_string()),
            }
        }
        None => SelectedRoute {
            path: "unknown".to_string(),
            local_candidate_type: None,
            remote_candidate_type: None,
        },
    }
}

fn candidate_type_label(t: RTCIceCandidateType) -> &'static str {
    match t {
        RTCIceCandidateType::Host => "host",
        RTCIceCandidateType::Srflx => "srflx",
        RTCIceCandidateType::Prflx => "prflx",
        RTCIceCandidateType::Relay => "relay",
        RTCIceCandidateType::Unspecified => "unknown",
    }
}
