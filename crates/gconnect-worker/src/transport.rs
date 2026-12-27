use anyhow::{Context, bail};
use bytes::Bytes;
use gconnect_signaling::{
    IceServerConfig, SelectedRoute, WebRtcEndpointConfig, extract_sdp_dtls_fingerprint,
    inspect_selected_route,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use webrtc::api::APIBuilder;
use webrtc::api::interceptor_registry::register_default_interceptors;
use webrtc::api::media_engine::{MIME_TYPE_H264, MediaEngine};
use webrtc::data_channel::RTCDataChannel;
use webrtc::ice_transport::ice_candidate::RTCIceCandidateInit;
use webrtc::interceptor::registry::Registry;
use webrtc::media::Sample;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::rtp_transceiver::rtp_codec::RTCRtpCodecCapability;
use webrtc::track::track_local::TrackLocal;
use webrtc::track::track_local::track_local_static_sample::TrackLocalStaticSample;

use crate::capture::{FrameSource, SyntheticFrameSource};
use crate::encoder::{EncodedAccessUnit, H264Encoder};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaTransportStats {
    pub scenario: String,
    pub connected: bool,
    pub setup_ms: u64,
    pub first_frame_ms: Option<u64>,
    pub frames_sent: usize,
    pub frames_received: usize,
    pub sender_route: SelectedRoute,
    pub receiver_route: SelectedRoute,
    pub control_roundtrip_ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransportBenchmarkReport {
    pub selected_engine: String,
    pub rationale: String,
    pub results: Vec<MediaTransportStats>,
}

pub struct WebRtcMediaSender {
    pub pc: Arc<RTCPeerConnection>,
    pub video_track: Arc<TrackLocalStaticSample>,
    pub input_channel: Arc<RTCDataChannel>,
    pub local_dtls_fp: String,
    pub local_offer_sdp: String,
}

impl WebRtcMediaSender {
    pub async fn create_offer(cfg: &WebRtcEndpointConfig) -> anyhow::Result<Self> {
        let mut m = MediaEngine::default();
        m.register_default_codecs()?;
        let mut registry = Registry::new();
        registry = register_default_interceptors(registry, &mut m)?;
        let api = APIBuilder::new()
            .with_media_engine(m)
            .with_interceptor_registry(registry)
            .build();

        let pc = Arc::new(api.new_peer_connection(cfg.to_rtc_configuration()).await?);
        let video_track = Arc::new(TrackLocalStaticSample::new(
            RTCRtpCodecCapability {
                mime_type: MIME_TYPE_H264.to_owned(),
                ..Default::default()
            },
            "g-connect-video".to_owned(),
            "g-connect-desktop".to_owned(),
        ));
        let _rtp_sender = pc
            .add_track(Arc::clone(&video_track) as Arc<dyn TrackLocal + Send + Sync>)
            .await?;

        let input_channel = pc.create_data_channel("g-connect-input-v1", None).await?;
        let offer = pc.create_offer(None).await?;
        let mut gather_complete = pc.gathering_complete_promise().await;
        pc.set_local_description(offer).await?;
        let _ = tokio::time::timeout(Duration::from_secs(5), gather_complete.recv()).await;

        let local_desc = pc
            .local_description()
            .await
            .context("missing local SDP after gathering")?;
        let local_dtls_fp = extract_sdp_dtls_fingerprint(&local_desc.sdp)
            .context("missing DTLS fingerprint in local media SDP")?;

        Ok(Self {
            pc,
            video_track,
            input_channel,
            local_dtls_fp,
            local_offer_sdp: local_desc.sdp,
        })
    }

    pub async fn apply_answer(&self, answer_sdp: &str) -> anyhow::Result<String> {
        let remote_fp = extract_sdp_dtls_fingerprint(answer_sdp)
            .context("missing DTLS fingerprint in remote answer SDP")?;
        self.pc
            .set_remote_description(RTCSessionDescription::answer(answer_sdp.to_string())?)
            .await?;
        Ok(remote_fp)
    }

    pub async fn add_candidate(&self, candidate: &str, sdp_mid: Option<String>, sdp_mline_index: Option<u16>) -> anyhow::Result<()> {
        self.pc
            .add_ice_candidate(RTCIceCandidateInit {
                candidate: candidate.to_string(),
                sdp_mid,
                sdp_mline_index,
                username_fragment: None,
            })
            .await?;
        Ok(())
    }

    pub async fn write_h264_unit(&self, unit: &EncodedAccessUnit, duration: Duration) -> anyhow::Result<()> {
        self.video_track
            .write_sample(&Sample {
                data: Bytes::from(unit.data.clone()),
                duration,
                ..Default::default()
            })
            .await?;
        Ok(())
    }

    pub async fn selected_route(&self) -> SelectedRoute {
        inspect_selected_route(&self.pc).await
    }

    pub async fn close(&self) -> anyhow::Result<()> {
        self.pc.close().await?;
        Ok(())
    }
}

/// Runs a repeatable H.264 + DataChannel transport verification between a sender and receiver
/// for direct, forced-TURN relay, or blocked-without-relay configurations. Inspects ACTUAL
/// selected ICE candidate pairs rather than merely advertised addresses.
pub async fn run_media_transport_scenario(
    scenario: &str,
    ice_servers: Vec<IceServerConfig>,
    force_relay: bool,
    timeout: Duration,
) -> anyhow::Result<MediaTransportStats> {
    let start = Instant::now();
    let cfg = WebRtcEndpointConfig {
        ice_servers,
        force_relay,
    };

    let sender = WebRtcMediaSender::create_offer(&cfg).await?;

    // Build independent WebRTC receiver.
    let mut m = MediaEngine::default();
    m.register_default_codecs()?;
    let mut registry = Registry::new();
    registry = register_default_interceptors(registry, &mut m)?;
    let api = APIBuilder::new()
        .with_media_engine(m)
        .with_interceptor_registry(registry)
        .build();
    let recv_pc = Arc::new(api.new_peer_connection(cfg.to_rtc_configuration()).await?);

    let frames_rx = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let first_frame_ms = Arc::new(tokio::sync::Mutex::new(None::<u64>));
    let first_frame_notify = Arc::new(Notify::new());
    let dc_roundtrip_ok = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let dc_notify = Arc::new(Notify::new());

    let frames_rx_cb = Arc::clone(&frames_rx);
    let first_ms_cb = Arc::clone(&first_frame_ms);
    let first_notify_cb = Arc::clone(&first_frame_notify);
    recv_pc.on_track(Box::new(move |track, _receiver, _transceiver| {
        let frames_rx_t = Arc::clone(&frames_rx_cb);
        let first_ms_t = Arc::clone(&first_ms_cb);
        let first_notify_t = Arc::clone(&first_notify_cb);
        Box::pin(async move {
            let mut buf = vec![0u8; 65_536];
            while let Ok((_pkt, _)) = track.read(&mut buf).await {
                let count = frames_rx_t.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                if count == 1 {
                    let mut guard = first_ms_t.lock().await;
                    if guard.is_none() {
                        *guard = Some(start.elapsed().as_millis() as u64);
                    }
                    first_notify_t.notify_waiters();
                }
            }
        })
    }));

    let dc_ok_cb = Arc::clone(&dc_roundtrip_ok);
    let dc_notify_cb = Arc::clone(&dc_notify);
    recv_pc.on_data_channel(Box::new(move |dc| {
        let dc_ok_inner = Arc::clone(&dc_ok_cb);
        let dc_notify_inner = Arc::clone(&dc_notify_cb);
        Box::pin(async move {
            let dc_for_msg = Arc::clone(&dc);
            dc.on_message(Box::new(move |msg| {
                let dc_reply = Arc::clone(&dc_for_msg);
                let dc_ok_m = Arc::clone(&dc_ok_inner);
                let dc_notify_m = Arc::clone(&dc_notify_inner);
                Box::pin(async move {
                    if msg.data.as_ref() == b"g-connect-input-ping" {
                        let _ = dc_reply.send_text("g-connect-input-pong".to_string()).await;
                        dc_ok_m.store(true, std::sync::atomic::Ordering::SeqCst);
                        dc_notify_m.notify_waiters();
                    }
                })
            }));
        })
    }));

    let connected_notify = Arc::new(Notify::new());
    let conn_cb = Arc::clone(&connected_notify);
    sender.pc.on_peer_connection_state_change(Box::new(move |st| {
        if st == RTCPeerConnectionState::Connected {
            conn_cb.notify_waiters();
        }
        Box::pin(async {})
    }));

    recv_pc
        .set_remote_description(RTCSessionDescription::offer(sender.local_offer_sdp.clone())?)
        .await?;
    let answer = recv_pc.create_answer(None).await?;
    let mut recv_gather = recv_pc.gathering_complete_promise().await;
    recv_pc.set_local_description(answer).await?;
    let _ = tokio::time::timeout(Duration::from_secs(5), recv_gather.recv()).await;

    let recv_local = recv_pc
        .local_description()
        .await
        .context("missing receiver local SDP")?;
    let _ = sender.apply_answer(&recv_local.sdp).await?;

    let connected = if sender.pc.connection_state() == RTCPeerConnectionState::Connected {
        true
    } else {
        tokio::time::timeout(timeout, connected_notify.notified())
            .await
            .is_ok()
    };

    let setup_ms = start.elapsed().as_millis() as u64;
    if !connected {
        let s_route = sender.selected_route().await;
        let r_route = inspect_selected_route(&recv_pc).await;
        let _ = sender.close().await;
        let _ = recv_pc.close().await;
        return Ok(MediaTransportStats {
            scenario: scenario.to_string(),
            connected: false,
            setup_ms,
            first_frame_ms: None,
            frames_sent: 0,
            frames_received: 0,
            sender_route: s_route,
            receiver_route: r_route,
            control_roundtrip_ok: false,
        });
    }

    // Generate and encode 6 synthetic frames into real H.264 Annex-B units.
    let mut src = SyntheticFrameSource::new(160, 120);
    let raw_frames: Vec<_> = (0..6)
        .map(|_| src.next_frame())
        .collect::<anyhow::Result<Vec<_>>>()?;
    let refs: Vec<&[u8]> = raw_frames.iter().map(|f| f.data.as_slice()).collect();
    let encoder = H264Encoder::auto_select(160, 120, 30);
    let units = encoder.encode_bgra_frames(&refs)?;
    if units.is_empty() {
        bail!("encoder emitted 0 H.264 access units");
    }

    // Wait briefly for input DataChannel open, send ping, and stream H.264 frames.
    for _ in 0..30 {
        if sender.input_channel.ready_state()
            == webrtc::data_channel::data_channel_state::RTCDataChannelState::Open
        {
            let _ = sender
                .input_channel
                .send_text("g-connect-input-ping".to_string())
                .await;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    for unit in &units {
        sender
            .write_h264_unit(unit, Duration::from_millis(33))
            .await?;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let _ = tokio::time::timeout(Duration::from_secs(2), first_frame_notify.notified()).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), dc_notify.notified()).await;

    let sender_route = sender.selected_route().await;
    let receiver_route = inspect_selected_route(&recv_pc).await;
    let first_ms = *first_frame_ms.lock().await;
    let rx_count = frames_rx.load(std::sync::atomic::Ordering::SeqCst);
    let ctrl_ok = dc_roundtrip_ok.load(std::sync::atomic::Ordering::SeqCst);

    let _ = sender.close().await;
    let _ = recv_pc.close().await;

    Ok(MediaTransportStats {
        scenario: scenario.to_string(),
        connected: true,
        setup_ms,
        first_frame_ms: first_ms,
        frames_sent: units.len(),
        frames_received: rx_count,
        sender_route,
        receiver_route,
        control_roundtrip_ok: ctrl_ok,
    })
}
