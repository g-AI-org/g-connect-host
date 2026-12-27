use async_trait::async_trait;
use gconnect_host_core::engine::{AuthState, NoopMediaController};
use gconnect_host_core::store::{EnrolledClient, HostIdentityConfig};
use gconnect_host_core::*;
use gconnect_protocol::*;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

struct StaticApprover {
    approve: bool,
    allow_input: bool,
}

#[async_trait]
impl GuestApprovalHandler for StaticApprover {
    async fn decide(&self, _guest_label: &str, _sas: &str, req_input: bool) -> (bool, bool, bool, String) {
        (
            self.approve,
            self.approve,
            self.approve && self.allow_input && req_input,
            if self.approve { "Approved by local user.".into() } else { "Declined by local user.".into() },
        )
    }
}

#[tokio::test]
async fn shared_protocol_v1_fixture_scenarios_all_pass() {
    let raw = include_str!("../../../protocol/v1/fixtures/session-contract.json");
    let doc: Value = serde_json::from_str(raw).unwrap();
    let env_cfg = &doc["environment"];
    let host_fp = env_cfg["host_dtls_fp"].as_str().unwrap();
    let client_fp = env_cfg["client_dtls_fp"].as_str().unwrap();

    for scenario in doc["scenarios"].as_array().unwrap() {
        let scenario_id = scenario["id"].as_str().unwrap();
        let clock = Arc::new(ManualClock::new(env_cfg["clock_start_ms"].as_u64().unwrap()));

        let host_kp = IdentityKeypair::generate("inst");
        let mut stored_kp = host_kp.to_stored();
        stored_kp.id = env_cfg["installation_id"].as_str().unwrap().to_string();

        let client_id = scenario["client_id"].as_str().unwrap().to_string();
        let grants: BTreeSet<Grant> = serde_json::from_value(scenario["client_grants"].clone()).unwrap();
        let grant_revision = scenario["grant_revision"].as_u64().unwrap();
        let revoked = scenario.get("revoked").and_then(|v| v.as_bool()).unwrap_or(false);
        let is_guest = scenario.get("is_guest").and_then(|v| v.as_bool()).unwrap_or(false);

        let mut clients = BTreeMap::new();
        if !is_guest && scenario_id != "unpaired_client_discloses_no_os" {
            let ck = IdentityKeypair::generate("dev");
            clients.insert(
                client_id.clone(),
                EnrolledClient {
                    client_id: client_id.clone(),
                    name: "Test Client".to_string(),
                    public_key_b64url: ck.public_key_b64url(),
                    grants: grants.clone(),
                    grant_revision,
                    revoked,
                    enrolled_at_ms: 1,
                },
            );
        }

        let mut local_auto_login_users = BTreeSet::new();
        if scenario.get("local_auto_login_enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
            local_auto_login_users.insert("alice".to_string());
        }

        let config = HostIdentityConfig {
            machine_id: env_cfg["machine_id"].as_str().unwrap().to_string(),
            machine_name: env_cfg["machine_name"].as_str().unwrap().to_string(),
            os_id: env_cfg["os_id"].as_str().unwrap().to_string(),
            os_name: env_cfg["os_name"].as_str().unwrap().to_string(),
            routing_peer_id: "gc-fixture-peer".to_string(),
            keypair: stored_kp,
            global_grant_revision: grant_revision,
            local_auto_login_users,
            clients,
            pending_pairing: None,
        };
        let store = HostStore::from_synthetic_fixture(config).unwrap();
        let boot = BootIdentity::simulated(
            env_cfg["boot_id"].as_str().unwrap(),
            env_cfg["daemon_instance_id"].as_str().unwrap(),
        );
        let initial_lock: LockState =
            serde_json::from_value(scenario["initial_lock_state"].clone()).unwrap();
        let login = Arc::new(SimulatedLoginBackend::new(initial_lock, false));
        let sbm: Arc<dyn SbmAdapter> = if scenario.get("sbm_enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
            Arc::new(SimulatedSbmAdapter::with_default_targets())
        } else {
            Arc::new(DisabledSbmAdapter)
        };
        let media = Arc::new(NoopMediaController::new(true));
        let engine = HostSessionEngine::new(store, boot, clock.clone(), login.clone(), sbm, media.clone(), None);

        if let Some(seen) = scenario.get("seen_request_ids").and_then(|v| v.as_array()) {
            for r in seen {
                engine.mark_request_seen(r.as_str().unwrap());
            }
        }

        let mut ctx = SessionContext::new(host_fp, client_fp);
        if scenario_id != "unpaired_client_discloses_no_os" {
            if is_guest {
                ctx.auth = AuthState::AuthenticatedGuest {
                    session_id: "guest_sess_1".to_string(),
                    guest_id: client_id.clone(),
                    grants: grants.clone(),
                };
            } else {
                ctx.auth = AuthState::AuthenticatedPaired {
                    session_id: "sess_fixture_1".to_string(),
                    client_id: client_id.clone(),
                };
            }
        }

        let req_env: Envelope = serde_json::from_value(scenario["request"].clone()).unwrap();
        clock.set_ms(req_env.timestamp_ms);
        let outcome = engine.handle_message(&mut ctx, req_env).await;
        assert_eq!(outcome.responses.len(), 1, "scenario {scenario_id}");
        let resp = &outcome.responses[0];

        if scenario["expected_outcome"].as_str().unwrap() == "ok" {
            let expected: Envelope = serde_json::from_value(scenario["expected_response"].clone()).unwrap();
            assert_eq!(resp, &expected, "scenario {scenario_id} response mismatch");
            if let Some(post) = scenario.get("postconditions") {
                let expected_lock: LockState = serde_json::from_value(post["lock_state"].clone()).unwrap();
                assert_eq!(login.current_lock_state(), expected_lock, "scenario {scenario_id}");
                assert_eq!(media.is_worker_running(), post["media_worker_running"].as_bool().unwrap());
            }
        } else {
            assert_eq!(resp.msg_type, "error", "scenario {scenario_id} expected error");
            let err: ErrorPayload = resp.parse_payload().unwrap();
            let expected_code: ErrorCode =
                serde_json::from_value(scenario["expected_error_code"].clone()).unwrap();
            assert_eq!(err.code, expected_code, "scenario {scenario_id} error code mismatch");

            if let Some(forbidden) = scenario.get("must_not_contain_fields").and_then(|v| v.as_array()) {
                let raw_resp = serde_json::to_string(resp).unwrap();
                for field in forbidden {
                    let f = field.as_str().unwrap();
                    assert!(!raw_resp.contains(f), "scenario {scenario_id} leaked field {f}");
                }
            }
        }
    }
}

#[tokio::test]
async fn mutual_auth_login_paths_sbm_and_disconnect_rules() {
    let clock = Arc::new(ManualClock::new(1_798_100_000_000));
    let mut store = HostStore::initialize_new(None, "Test Laptop", "arch", "Arch Linux", None).unwrap();
    let client_kp = IdentityKeypair::generate("dev");
    let client_id = client_kp.id();
    let mut grants = Grant::owner_default();
    grants.insert(Grant::AutoLogin);
    store
        .enroll_client(&client_id, "MacBook", client_kp.public_key_b64url(), grants, clock.as_ref())
        .unwrap();
    let inst_id = store.installation_id().to_string();
    let host_pub = store.keypair().public_identity();

    let boot = BootIdentity::simulated("boot_A", "dmn_1");
    let login = Arc::new(SimulatedLoginBackend::new(LockState::LockedGreeter, true));
    login.set_user_mfa("alice", "654321");
    let sbm = Arc::new(SimulatedSbmAdapter::with_default_targets());
    let media = Arc::new(NoopMediaController::new(true));
    let approver = Arc::new(StaticApprover { approve: true, allow_input: false });

    let engine = HostSessionEngine::new(
        store,
        boot,
        clock.clone(),
        login.clone(),
        sbm.clone(),
        media.clone(),
        Some(approver),
    );

    let host_fp = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
    let client_fp = "11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00";
    let mut ctx = SessionContext::new(host_fp, client_fp);

    // 1. Mutual DTLS-bound handshake.
    let client_nonce = random_nonce_b64url();
    let hello = Envelope::new(
        "auth_hello",
        "r1",
        clock.now_ms(),
        &AuthHello {
            client_id: client_id.clone(),
            client_nonce: client_nonce.clone(),
            client_dtls_fp: client_fp.to_string(),
            pairing_token: None,
            client_public_key_b64url: None,
            client_name: None,
        },
    )
    .unwrap();
    let out = engine.handle_message(&mut ctx, hello).await;
    let challenge: AuthChallenge = out.responses[0].parse_payload().unwrap();
    let host_tr = AuthTranscript {
        role: "host".to_string(),
        session_id: challenge.session_id.clone(),
        client_id: client_id.clone(),
        host_id: inst_id.clone(),
        client_nonce: client_nonce.clone(),
        host_nonce: challenge.host_nonce.clone(),
        client_dtls_fp: client_fp.to_string(),
        host_dtls_fp: host_fp.to_string(),
    };
    host_tr.verify(&host_pub, &challenge.host_signature).unwrap();

    let client_tr = AuthTranscript {
        role: "client".to_string(),
        ..host_tr
    };
    let sig = client_tr.sign(&client_kp).unwrap();
    let verify_env = Envelope::new(
        "auth_verify",
        "r2",
        clock.now_ms(),
        &AuthVerify {
            session_id: challenge.session_id.clone(),
            client_signature: sig,
        },
    )
    .unwrap();
    let out = engine.handle_message(&mut ctx, verify_env).await;
    assert_eq!(out.responses[0].msg_type, "auth_ok");

    // 2. Interactive cold login with password + second factor.
    let login_req = Envelope::new(
        "login_start",
        "r3",
        clock.now_ms(),
        &LoginStart {
            installation_id: inst_id.clone(),
            boot_id: "boot_A".to_string(),
            os_user: "alice".to_string(),
            mode: LoginMode::Interactive,
            expires_at_ms: clock.now_ms() + 60_000,
        },
    )
    .unwrap();
    let out = engine.handle_message(&mut ctx, login_req).await;
    let prompt1: LoginPrompt = out.responses[0].parse_payload().unwrap();
    assert_eq!(prompt1.style, PromptStyle::EchoOff);

    let pass_env = Envelope::new(
        "login_response",
        "r4",
        clock.now_ms(),
        &LoginResponse {
            attempt_id: prompt1.attempt_id.clone(),
            response: "correct-horse-battery".to_string(),
        },
    )
    .unwrap();
    let out = engine.handle_message(&mut ctx, pass_env).await;
    let prompt2: LoginPrompt = out.responses[0].parse_payload().unwrap();
    assert_eq!(prompt2.style, PromptStyle::EchoOn);

    let mfa_env = Envelope::new(
        "login_response",
        "r5",
        clock.now_ms(),
        &LoginResponse {
            attempt_id: prompt2.attempt_id.clone(),
            response: "654321".to_string(),
        },
    )
    .unwrap();
    let out = engine.handle_message(&mut ctx, mfa_env).await;
    let res: LoginResult = out.responses[0].parse_payload().unwrap();
    assert!(res.succeeded);
    assert_eq!(res.lock_state, LockState::Unlocked);

    // 3. SBM staging + inhibitor check + client disconnect keeps staged boot intact!
    let stage = Envelope::new(
        "boot_stage_request",
        "r6",
        clock.now_ms(),
        &BootStageRequest {
            target_id: "sbm-recovery".to_string(),
            confirmed: true,
        },
    )
    .unwrap();
    let out = engine.handle_message(&mut ctx, stage).await;
    let staged: BootStageResponse = out.responses[0].parse_payload().unwrap();
    assert!(staged.staged);

    sbm.set_inhibitors(vec!["pacman-update".to_string()]);
    let restart_blocked = Envelope::new(
        "restart_request",
        "r7",
        clock.now_ms(),
        &RestartRequest {
            attempt_id: Some(staged.attempt_id.clone()),
            confirmed: true,
        },
    )
    .unwrap();
    let out = engine.handle_message(&mut ctx, restart_blocked).await;
    let err: ErrorPayload = out.responses[0].parse_payload().unwrap();
    assert_eq!(err.code, ErrorCode::RestartInhibited);

    // Client disconnects -> media stopped if running, pending login cancelled,
    // BUT already staged SBM selection remains intact!
    engine.handle_disconnect(&mut ctx, "client_closed").await;
    assert_eq!(sbm.staged_target_id().as_deref(), Some("sbm-recovery"));
}
