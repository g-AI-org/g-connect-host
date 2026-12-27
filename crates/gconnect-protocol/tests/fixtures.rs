use gconnect_protocol::*;
use serde_json::Value;

#[test]
fn canonical_transcript_matches_shared_fixture() {
    let raw = include_str!("../../../protocol/v1/fixtures/crypto-transcript.json");
    let doc: Value = serde_json::from_str(raw).expect("valid fixture json");
    let fields = &doc["transcript_fields"];
    let transcript = AuthTranscript {
        role: fields["role"].as_str().unwrap().to_string(),
        session_id: fields["session_id"].as_str().unwrap().to_string(),
        client_id: fields["client_id"].as_str().unwrap().to_string(),
        host_id: fields["host_id"].as_str().unwrap().to_string(),
        client_nonce: fields["client_nonce"].as_str().unwrap().to_string(),
        host_nonce: fields["host_nonce"].as_str().unwrap().to_string(),
        client_dtls_fp: fields["client_dtls_fp"].as_str().unwrap().to_string(),
        host_dtls_fp: fields["host_dtls_fp"].as_str().unwrap().to_string(),
    };
    assert_eq!(
        transcript.canonical_string().unwrap(),
        doc["canonical_transcript"].as_str().unwrap()
    );

    let kp = IdentityKeypair::generate("dev");
    let sig = transcript.sign(&kp).unwrap();
    transcript.verify(&kp.public_identity(), &sig).unwrap();

    // Tampered DTLS fingerprint MUST fail channel binding verification!
    let mut tampered = transcript.clone();
    tampered.host_dtls_fp = "FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF".to_string();
    assert!(tampered.verify(&kp.public_identity(), &sig).is_err());
}

#[test]
fn guest_invitation_expiry_race_and_url_fragment() {
    let clock = ManualClock::new(1_798_100_000_000);
    let mut mgr = GuestInvitationManager::new();
    let inv = mgr.issue("gc_peer_abc123", GuestInvitationMode::PrefilledLink, &clock);

    // URL puts secret strictly in fragment, never query string.
    let url = create_invitation_url(
        "https://g-connect.example.org/",
        &inv.routing_peer_id,
        &inv.invitation_id,
        &inv.proof_secret,
    )
    .unwrap();
    assert!(!url.contains('?'));
    assert!(url.contains("#v=1&"));
    let parsed = parse_invitation_url(&url).unwrap();
    assert_eq!(parsed.peer_id, inv.routing_peer_id);
    assert_eq!(parsed.invitation_id, inv.invitation_id);
    assert_eq!(parsed.proof_secret, inv.proof_secret);

    // Race two joiners: first wins, second gets Consumed.
    let sas = mgr
        .consume(&inv.invitation_id, &inv.proof_secret, "sess_1", &clock)
        .unwrap();
    assert_eq!(sas.len(), 7);
    let second = mgr.consume(&inv.invitation_id, &inv.proof_secret, "sess_2", &clock);
    assert_eq!(second, Err(GuestJoinError::Consumed));

    // Expiry check after 2 minutes.
    let inv2 = mgr.issue("gc_peer_abc123", GuestInvitationMode::ShortCode, &clock);
    clock.advance_ms(INVITATION_TTL_MS);
    assert_eq!(
        mgr.consume(&inv2.invitation_id, &inv2.proof_secret, "sess_3", &clock),
        Err(GuestJoinError::Expired)
    );

    // Rate limiting check.
    let inv3 = mgr.issue("gc_peer_abc123", GuestInvitationMode::ShortCode, &clock);
    for _ in 0..4 {
        assert_eq!(
            mgr.consume(&inv3.invitation_id, "WRONG-CODE", "sess_bad", &clock),
            Err(GuestJoinError::Invalid)
        );
    }
    assert_eq!(
        mgr.consume(&inv3.invitation_id, "WRONG-CODE", "sess_bad", &clock),
        Err(GuestJoinError::RateLimited)
    );
    // Even the real code is blocked once rate-limited!
    assert_eq!(
        mgr.consume(&inv3.invitation_id, &inv3.proof_secret, "sess_good", &clock),
        Err(GuestJoinError::RateLimited)
    );
}
