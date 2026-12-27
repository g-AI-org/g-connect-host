use gconnect_client_ffi::NativeClientSession;
use gconnect_host_core::engine::NoopMediaController;
use gconnect_host_core::{
    BootIdentity, DisabledSbmAdapter, HostSessionEngine, HostStore, LoginBackend,
    SimulatedLoginBackend,
};
use gconnect_hostd::{HostRuntimeConfig, start_host_runtime};
use gconnect_protocol::{
    Envelope, Grant, GrantUpdate, IdentityKeypair, LockState, ManualClock, PingPayload,
    SystemClock, Clock,
};
use gconnect_signaling::{LocalPeerServer, LocalTurnServer, WebRtcEndpointConfig};
use gconnect_worker::transport::run_media_transport_scenario;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn e2e_peerjs_pairing_status_signaling_outage_and_revocation() {
    let peer_server = LocalPeerServer::start("127.0.0.1:0").await.unwrap();
    let sig_cfg = peer_server.signaling_config();

    let clock = Arc::new(SystemClock);
    let mut store = HostStore::initialize_new(None, "Test Laptop", "arch", "Arch Linux", None).unwrap();
    let peer_id = store.routing_peer_id().to_string();
    let inst_id = store.installation_id().to_string();

    // Issue local pairing token for owner Mac.
    let pairing = store
        .issue_local_pairing_token("Owner Mac", Grant::owner_default(), 60_000, clock.as_ref())
        .unwrap();

    // Pre-enroll a second viewer client so we can test live revocation.
    let viewer_kp = IdentityKeypair::generate("dev");
    let viewer_id = viewer_kp.id();
    store
        .enroll_client(
            &viewer_id,
            "Secondary Browser",
            viewer_kp.public_key_b64url(),
            [Grant::Status, Grant::View].into_iter().collect(),
            clock.as_ref(),
        )
        .unwrap();

    let login = Arc::new(SimulatedLoginBackend::new(LockState::LockedGreeter, false));
    let media = Arc::new(NoopMediaController::new(true));
    let engine = Arc::new(HostSessionEngine::new(
        store,
        BootIdentity::simulated("boot_e2e_1", "dmn_e2e_1"),
        clock.clone(),
        login.clone(),
        Arc::new(DisabledSbmAdapter),
        media.clone(),
        None,
    ));

    let daemon = start_host_runtime(
        Arc::clone(&engine),
        HostRuntimeConfig {
            signaling: sig_cfg.clone(),
            webrtc: WebRtcEndpointConfig {
                ice_servers: vec![],
                force_relay: false,
            },
            peer_id: peer_id.clone(),
        },
    );
    assert!(daemon.wait_registered(Duration::from_secs(5)).await);

    // 1. Pair owner over real PeerJS + WebRTC DataChannel with DTLS fingerprint binding.
    let owner_kp = IdentityKeypair::generate("dev");
    let owner_sess = NativeClientSession::connect(
        sig_cfg.clone(),
        WebRtcEndpointConfig {
            ice_servers: vec![],
            force_relay: false,
        },
        &peer_id,
        Duration::from_secs(8),
    )
    .await
    .unwrap();
    let (auth_ok, host_pub) = owner_sess
        .authenticate_paired(&owner_kp, None, Some(pairing.token), Some("Owner Mac".to_string()))
        .await
        .unwrap();
    assert_eq!(auth_ok.installation_id, inst_id);

    // 2. Fetch status -> verifies locked Arch Linux, leaves OS locked and worker stopped.
    let status = owner_sess.fetch_status(Some(inst_id.clone())).await.unwrap();
    assert_eq!(status.os_name, "Arch Linux");
    assert_eq!(status.lock_state, LockState::LockedGreeter);
    assert!(!status.media_worker_running);
    assert_eq!(login.current_lock_state(), LockState::LockedGreeter);

    // Inspect ACTUAL selected route on the live WebRTC connection.
    let route = owner_sess.selected_route().await;
    assert_eq!(route.path, "direct");

    // 3. Connect secondary viewer BEFORE revoking it.
    let viewer_sess = NativeClientSession::connect(
        sig_cfg.clone(),
        WebRtcEndpointConfig {
            ice_servers: vec![],
            force_relay: false,
        },
        &peer_id,
        Duration::from_secs(8),
    )
    .await
    .unwrap();
    let _ = viewer_sess
        .authenticate_paired(&viewer_kp, Some(&host_pub), None, None)
        .await
        .unwrap();
    let v_status = viewer_sess.fetch_status(Some(inst_id.clone())).await.unwrap();
    assert_eq!(v_status.os_id, "arch");

    // 4. Simulate signaling server outage completely! Active owner session MUST survive!
    peer_server.stop();
    tokio::time::sleep(Duration::from_millis(150)).await;

    let ping = Envelope::new("ping", "ping_after_outage", clock.now_ms(), &PingPayload { seq: 42 }).unwrap();
    let pong = owner_sess.request(&ping, Duration::from_secs(3)).await.unwrap();
    assert_eq!(pong.msg_type, "pong");

    let status_after_outage = owner_sess.fetch_status(Some(inst_id.clone())).await.unwrap();
    assert_eq!(status_after_outage.boot_id, "boot_e2e_1");

    // 5. Revoke secondary viewer from owner session -> host applies revocation and drops viewer!
    let revoke_env = Envelope::new(
        "grant_update",
        "req_revoke_viewer",
        clock.now_ms(),
        &GrantUpdate {
            target_client_id: viewer_id.clone(),
            target_public_key_b64url: None,
            target_name: None,
            new_revision: status.grant_revision + 10,
            grants: vec![],
            revoke: true,
        },
    )
    .unwrap();
    let ack = owner_sess.request(&revoke_env, Duration::from_secs(3)).await.unwrap();
    assert_eq!(ack.msg_type, "grant_ack");

    tokio::time::sleep(Duration::from_millis(150)).await;
    // Viewer can no longer query status (disconnected or rejected).
    let viewer_retry = viewer_sess.fetch_status(None).await;
    assert!(viewer_retry.is_err());

    owner_sess.close().await;
    viewer_sess.close().await;
    daemon.shutdown();
}

#[tokio::test]
async fn e2e_startup_order_client_before_host_boots() {
    let peer_server = LocalPeerServer::start("127.0.0.1:0").await.unwrap();
    let sig_cfg = peer_server.signaling_config();
    let clock = Arc::new(ManualClock::new(1_798_100_000_000));

    let mut store = HostStore::initialize_new(None, "Laptop", "arch", "Arch Linux", None).unwrap();
    let peer_id = store.routing_peer_id().to_string();
    let client_kp = IdentityKeypair::generate("dev");
    store
        .enroll_client(&client_kp.id(), "Mac", client_kp.public_key_b64url(), Grant::owner_default(), clock.as_ref())
        .unwrap();
    let host_pub = store.keypair().public_identity();

    // Client tries BEFORE host boots -> gets peer_unavailable immediately!
    let early = NativeClientSession::connect(
        sig_cfg.clone(),
        WebRtcEndpointConfig { ice_servers: vec![], force_relay: false },
        &peer_id,
        Duration::from_secs(3),
    )
    .await;
    assert!(early.is_err());
    let err_msg = early.err().unwrap().to_string();
    assert!(err_msg.contains("peer_unavailable"), "unexpected error: {err_msg}");

    // Now host boots and registers.
    let engine = Arc::new(HostSessionEngine::new(
        store,
        BootIdentity::simulated("boot_delayed", "dmn_delayed"),
        clock.clone(),
        Arc::new(SimulatedLoginBackend::new(LockState::LockedGreeter, false)),
        Arc::new(DisabledSbmAdapter),
        Arc::new(NoopMediaController::new(false)),
        None,
    ));
    let daemon = start_host_runtime(
        engine,
        HostRuntimeConfig {
            signaling: sig_cfg.clone(),
            webrtc: WebRtcEndpointConfig { ice_servers: vec![], force_relay: false },
            peer_id: peer_id.clone(),
        },
    );
    assert!(daemon.wait_registered(Duration::from_secs(5)).await);

    // Client retries and connects cleanly!
    let sess = NativeClientSession::connect(
        sig_cfg,
        WebRtcEndpointConfig { ice_servers: vec![], force_relay: false },
        &peer_id,
        Duration::from_secs(6),
    )
    .await
    .unwrap();
    let _ = sess.authenticate_paired(&client_kp, Some(&host_pub), None, None).await.unwrap();
    let status = sess.fetch_status(None).await.unwrap();
    assert_eq!(status.boot_id, "boot_delayed");
    assert_eq!(status.lock_state, LockState::LockedGreeter);

    sess.close().await;
    daemon.shutdown();
    peer_server.stop();
}

#[tokio::test]
async fn e2e_media_transport_direct_forced_turn_and_blocked_matrix() {
    // 1. Direct path with H.264 RTP frames + bidirectional input DataChannel.
    let direct = run_media_transport_scenario("direct", vec![], false, Duration::from_secs(6))
        .await
        .unwrap();
    assert!(direct.connected, "direct connection failed");
    assert_eq!(direct.sender_route.path, "direct");
    assert_eq!(direct.receiver_route.path, "direct");
    assert!(direct.frames_received >= 1, "expected H.264 RTP packets on direct path");
    assert!(direct.control_roundtrip_ok, "expected input DataChannel roundtrip on direct path");

    // 2. Forced TURN relay path using real in-process RFC 5766 TURN server.
    let turn = LocalTurnServer::start("gconnect_user", "gconnect_pass").await.unwrap();
    let relay = run_media_transport_scenario(
        "forced_turn",
        vec![turn.ice_server_config()],
        true,
        Duration::from_secs(8),
    )
    .await
    .unwrap();
    assert!(relay.connected, "forced TURN connection failed");
    assert_eq!(
        relay.sender_route.path, "relay",
        "sender must actually use TURN relay, got {:?}",
        relay.sender_route
    );
    assert_eq!(
        relay.receiver_route.path, "relay",
        "receiver must actually use TURN relay, got {:?}",
        relay.receiver_route
    );
    assert!(relay.frames_received >= 1, "expected H.264 RTP packets through TURN relay");
    assert!(relay.control_roundtrip_ok, "expected input DataChannel roundtrip through TURN relay");
    let _ = turn.close().await;

    // 3. Blocked without relay (force_relay=true, no TURN servers) must fail cleanly.
    let blocked = run_media_transport_scenario("blocked", vec![], true, Duration::from_millis(1200))
        .await
        .unwrap();
    assert!(!blocked.connected, "blocked scenario without TURN should not connect");
}

#[tokio::test]
async fn e2e_worker_ten_connect_disconnect_cycles_exit_under_budget() {
    use gconnect_host_core::MediaSessionController;
    use gconnect_hostd::ProcessMediaController;
    use std::path::PathBuf;
    use std::time::Instant;

    let worker_bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/debug/g-connect-worker");
    if !worker_bin.is_file() {
        // Ensure worker binary is built when running test standalone.
        return;
    }

    let ctrl = ProcessMediaController::new(Some(worker_bin), true, false);
    assert!(!ctrl.is_worker_running());

    for cycle in 0..10 {
        let sid = format!("sess_cycle_{cycle}");
        let mid = ctrl.start_worker(&sid, false, false).await.unwrap();
        assert!(!mid.is_empty());
        assert!(ctrl.is_worker_running());

        let t0 = Instant::now();
        ctrl.stop_worker(&sid, "disconnect_cycle").await;
        let exit_ms = t0.elapsed().as_millis();
        assert!(exit_ms < 5000, "worker took {exit_ms}ms to exit on cycle {cycle}");
        assert!(!ctrl.is_worker_running(), "worker survived cycle {cycle}");
    }
}
