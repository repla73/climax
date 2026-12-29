// Focused idle-v2 core regressions use the real protected Authority store and
// authenticated TLS peer. Native tests require the existing CLIMAX_TEST_ROOT.
use super::*;
use climax_host_channel::{idle::PolicyHead, transport::Channel};
#[path = "../../../host-channel/tests/support/mod.rs"]
mod tls;
fn at(now_ms: u64) -> Time { Time { now_ms, uncertainty_ms: 0 } }
struct Idle {
    f: Fixture,
    host_key: SigningKey,
    host: Channel<tokio::io::DuplexStream>,
    server: Channel<tokio::io::DuplexStream>,
}
impl Idle {
    async fn new(applied: bool) -> Self {
        let mut f = Fixture::new();
        let certificates = tls::Certificates::new();
        let (host, server) = certificates.pair().await;
        let host_key = SigningKey::ephemeral().unwrap();
        let mut registration = registration(&mut f, &host_key);
        registration.channel_fingerprint = hash(certificates.host.as_ref());
        registration.supported_modes.insert("bounded_offline".into());
        registration.consent = host_key.sign(HOST_PROOF_DOMAIN, &json!({
            "enrollment":registration.enrollment,"channel_fingerprint":registration.channel_fingerprint,
            "supported_modes":registration.supported_modes,"challenge":registration.challenge,
            "expires_ms":registration.expires_ms})).unwrap();
        f.act(Mutation::RegisterHost { registration }).unwrap();
        let mut fixture = Self { f, host_key, host, server };
        if applied { fixture.apply(10_000); }
        fixture
    }
    fn apply(&mut self, now: u64) {
        let publication = self.f.c.host_publication(self.server.peer(), "host-a", at(now)).unwrap();
        let head = PolicyHead::from_publication(&publication).unwrap();
        let ack = self.host_key.sign(HOST_ACK_DOMAIN, &HostApplication {
            schema:"climax.host-application/1".into(), authority_id:head.authority_id,
            authority_generation:head.authority_generation, target:head.target,
            revision:head.control_revision, digest:head.update_digest, observed_ms:now, expires_ms:now+30_000,
        }).unwrap();
        self.f.c.acknowledge("host-a", &ack, at(now)).unwrap();
    }
    fn head(&mut self, now: u64) -> Result<Option<PolicyHead>> {
        self.f.c.host_idle_head(self.server.peer(), "host-a", at(now))
    }
    fn target(&self) -> Value { self.f.c.store.state.hosts["host-a"].registration.enrollment["target"].clone() }
}
#[tokio::test]
async fn clock_change_wake_before_future_expiry_checks_live_highwater_without_writing_floor() {
    let mut idle = Idle::new(true).await;
    idle.f.c.register_idle_credential_expiry(idle.server.peer(), "host-a", 13_000, at(10_000)).unwrap();
    let before = idle.f.c.store.state.clone();
    let floor = idle.f.c.floor();
    let protected = fs::read(idle.f.root.join("protected/FLOOR")).unwrap();
    // The owner uses this same entrypoint after a realtime timer cancellation,
    // even when the resampled time has not reached the retained deadline.
    idle.f.c.process_idle_expiry(at(12_000)).unwrap();
    assert_eq!(idle.f.c.highwater, 12_000);
    assert_eq!(idle.f.c.next_idle_expiry_ms(), Some(13_000));
    assert_eq!(idle.f.c.store.state, before);
    assert_eq!(idle.f.c.floor(), floor);
    assert_eq!(fs::read(idle.f.root.join("protected/FLOOR")).unwrap(), protected);
    assert_eq!(idle.f.c.process_idle_expiry(at(11_000)), Err("untrusted_time"));
    assert_eq!(idle.f.c.highwater, 12_000);
    assert_eq!(idle.f.c.next_idle_expiry_ms(), Some(13_000));
    assert_eq!(idle.f.c.store.state, before);
    assert_eq!(idle.f.c.floor(), floor);
    assert_eq!(fs::read(idle.f.root.join("protected/FLOOR")).unwrap(), protected);
}
#[tokio::test]
async fn matching_idle_heads_leave_history_policy_and_protected_floor_unchanged() {
    let mut idle = Idle::new(true).await;
    let publication = idle.f.c.host_publication(idle.server.peer(), "host-a", at(10_000)).unwrap();
    let expected = PolicyHead::from_publication(&publication).unwrap();
    assert_eq!(expected.update_digest, hash(&publication.update.payload));
    let before = idle.f.c.store.state.clone();
    let floor = idle.f.c.floor();
    let protected = fs::read(idle.f.root.join("protected/FLOOR")).unwrap();
    for tick in 0..1000 { assert_eq!(idle.head(10_000 + tick).unwrap(), Some(expected.clone())); }
    assert_eq!(idle.f.c.store.state, before);
    assert_eq!(idle.f.c.floor(), floor);
    assert_eq!(fs::read(idle.f.root.join("protected/FLOOR")).unwrap(), protected);
}
#[tokio::test]
async fn idle_only_restart_may_rollback_but_live_process_may_not() {
    let mut idle = Idle::new(true).await;
    assert!(idle.head(140_000).unwrap().is_some());
    assert_eq!(idle.f.c.store.state.last_now_ms, 10_000);
    assert_eq!(idle.head(120_000), Err("untrusted_time"));
    // Closing/replacing the transport cannot erase the canonical live highwater.
    let certificates = tls::Certificates::new();
    let (_, different_peer) = certificates.pair().await;
    assert_eq!(idle.f.c.host_idle_head(different_peer.peer(), "host-a", at(120_000)), Err("untrusted_time"));
    idle.f = idle.f.reopen();
    assert!(idle.head(120_000).unwrap().is_some());
}
#[tokio::test]
async fn issued_t100_expiry_t130_observed_t140_rejects_restart_t120() {
    let mut idle = Idle::new(true).await;
    let policy_revision = idle.f.revision();
    let target = idle.target();
    idle.f.c.issuance(&target, 130_000, at(100_000)).unwrap();
    assert_eq!(idle.f.revision(), policy_revision);
    assert_eq!(idle.f.c.next_idle_expiry_ms(), Some(130_000));
    assert!(idle.head(120_000).unwrap().is_none());
    let floor = idle.f.c.floor();
    assert!(idle.head(140_000).unwrap().is_some());
    assert_eq!(idle.f.c.floor().sequence, floor.sequence + 1);
    assert_eq!(idle.f.c.store.state.last_now_ms, 140_000);
    assert_eq!(idle.f.revision(), policy_revision);
    let covered = idle.f.c.floor();
    for now in (140_000..640_000).step_by(500) {
        assert!(idle.head(now).unwrap().is_some());
    }
    assert_eq!(idle.f.c.floor(), covered, "forward probes after the one security crossing are write-silent");
    idle.f = idle.f.reopen();
    assert_eq!(idle.head(120_000), Err("untrusted_time"));
}
#[tokio::test]
async fn shorter_evidence_hidden_by_peak_still_requires_every_full_application() {
    let mut idle = Idle::new(true).await;
    let target = idle.target();
    idle.f.c.issuance(&target, 180_000, at(100_000)).unwrap();
    idle.f.c.issuance(&target, 130_000, at(110_000)).unwrap();
    let floor = idle.f.c.floor();
    assert_eq!(idle.f.c.next_idle_expiry_ms(), Some(180_000));
    for now in (110_000..180_000).step_by(500) {
        assert!(idle.head(now).unwrap().is_none(), "the unchanged head is not write-silent while any peak remains");
    }
    assert_eq!(idle.f.c.floor(), floor);
    assert!(idle.head(180_000).unwrap().is_some());
    assert_eq!(idle.f.c.floor().sequence, floor.sequence + 1);
    idle.f = idle.f.reopen();
    assert_eq!(idle.head(120_000), Err("untrusted_time"));
}
#[tokio::test]
async fn metadata_sequence_invalidates_cached_deadline_without_policy_revision_change() {
    let mut idle = Idle::new(true).await;
    assert_eq!(idle.f.c.next_idle_expiry_ms(), None);
    let revision = idle.f.revision();
    let target = idle.target();
    idle.f.c.issuance(&target, 30_000, at(11_000)).unwrap();
    assert_eq!(idle.f.revision(), revision);
    assert_eq!(idle.f.c.next_idle_expiry_ms(), Some(30_000));
    idle.f.c.issuance(&target, 50_000, at(12_000)).unwrap();
    assert_eq!(idle.f.c.next_idle_expiry_ms(), Some(50_000));
    let before = idle.f.c.floor();
    // This is the timer path: no probe and no connected transport is required.
    idle.f.c.process_idle_expiry(at(50_000)).unwrap();
    assert_eq!(idle.f.c.floor().sequence, before.sequence + 1);
    assert_eq!(idle.f.c.next_idle_expiry_ms(), None);
    let after = idle.f.c.floor();
    idle.f.c.process_idle_expiry(at(60_000)).unwrap();
    assert_eq!(idle.f.c.floor(), after);
}
#[tokio::test]
async fn full_application_is_required_for_missing_or_changed_acceptance_and_unhealthy_modes() {
    let mut idle = Idle::new(false).await;
    assert!(idle.head(10_000).unwrap().is_none());
    idle.apply(10_000);
    let first = idle.head(10_000).unwrap().unwrap();
    idle.f.act(Mutation::SetMode { mode:Mode::Online, offline_window_ms:60_000 }).unwrap();
    assert!(idle.head(10_000).unwrap().is_none());
    idle.apply(10_000);
    let changed = idle.head(10_000).unwrap().unwrap();
    assert!(changed.control_revision > first.control_revision);
    assert_ne!(changed.update_digest, first.update_digest);
    idle.f.act(Mutation::SetMode { mode:Mode::BoundedOffline, offline_window_ms:60_000 }).unwrap();
    assert!(idle.head(10_000).unwrap().is_none());
    let mut idle = Idle::new(true).await;
    idle.f.act(Mutation::EnterMaintenance { reason:"maintenance test".into() }).unwrap();
    assert!(idle.head(10_000).unwrap().is_none());
    let mut idle = Idle::new(true).await;
    idle.f.act(Mutation::PrepareRelocation { reason:"issuer fence test".into() }).unwrap();
    assert!(idle.head(10_000).unwrap().is_none());
    let mut idle = Idle::new(true).await;
    idle.f.act(Mutation::RevokeHost { host:"host-a".into() }).unwrap();
    assert!(idle.head(10_000).unwrap().is_none());
}
#[tokio::test]
async fn peer_authentication_error_is_not_a_fallback_or_an_expiry_commit() {
    let mut idle = Idle::new(true).await;
    let target = idle.target();
    idle.f.c.issuance(&target, 30_000, at(10_000)).unwrap();
    let before = idle.f.c.floor();
    let state = idle.f.c.store.state.clone();
    let protected = fs::read(idle.f.root.join("protected/FLOOR")).unwrap();
    // The client authenticates the Authority certificate, not the host one.
    assert_eq!(idle.f.c.host_idle_head(idle.host.peer(), "host-a", at(40_000)), Err("authentication"));
    assert_eq!(idle.f.c.floor(), before);
    assert_eq!(idle.f.c.store.state, state);
    assert_eq!(fs::read(idle.f.root.join("protected/FLOOR")).unwrap(), protected);
    // Rejection is write-silent, not permission to roll the live clock back.
    assert_eq!(idle.f.c.host_idle_head(idle.host.peer(), "host-a", at(35_000)), Err("untrusted_time"));
    assert_eq!(idle.head(35_000), Err("untrusted_time"));
    assert_eq!(idle.f.c.floor(), before);
    // The authenticated successor still owns the due expiry transition.
    assert!(idle.head(40_000).unwrap().is_some());
    assert_eq!(idle.f.c.floor().sequence, before.sequence + 1);
    assert_eq!(idle.f.c.store.state.last_now_ms, 40_000);
}
#[tokio::test]
async fn an_older_offline_peak_survives_return_to_online_until_its_crossing() {
    let mut idle = Idle::new(true).await;
    idle.f.act(Mutation::SetMode { mode:Mode::BoundedOffline, offline_window_ms:60_000 }).unwrap();
    idle.apply(10_000);
    idle.f.c.issue_policy_lease(idle.server.peer(), "host-a", at(10_000)).unwrap();
    // A later renewal advances the existing slot's peak beyond the state copy.
    idle.f.c.issue_policy_lease(idle.server.peer(), "host-a", at(20_000)).unwrap();
    idle.f.act_at(Mutation::SetMode { mode:Mode::Online, offline_window_ms:60_000 }, at(20_000)).unwrap();
    idle.apply(20_000);
    assert_eq!(idle.f.c.store.state.hosts["host-a"].last_evidence_expiry_ms, Some(80_000));
    assert_eq!(idle.f.c.next_idle_expiry_ms(), Some(80_000));
    assert!(idle.head(75_000).unwrap().is_none());
    assert!(idle.head(80_000).unwrap().is_some());
}
#[test]
fn retained_sessions_entitlements_and_profiles_coalesce_one_expiry_metadata_commit() {
    let mut f = Fixture::new();
    assert_eq!(f.c.next_idle_expiry_ms(), None);
    f.trust();
    f.link(&f.owner.clone(), "owner-account");
    let handle = f.session("owner-account", "idle-session", 1);
    assert_eq!(f.c.next_idle_expiry_ms(), Some(400_000));
    let corpus: Value = serde_json::from_slice(include_bytes!("../../../../tests/conformance/climax/v2/corpus.json")).unwrap();
    let mut entitlement = corpus["fixtures"]["execution-entitlement"].clone();
    entitlement["subject"] = f.c.store.state.subject(&f.owner);
    entitlement["revision"] = json!((f.revision()+1).to_string());
    entitlement["expires_ms"] = json!(450_000);
    f.act(Mutation::CreateEntitlement { entitlement }).unwrap();
    let before = f.c.floor();
    let revision = f.revision();
    let sessions = f.c.store.state.sessions.clone();
    let entitlements = f.c.store.state.entitlements.clone();
    f.c.process_idle_expiry(at(950_000)).unwrap();
    assert_eq!(f.c.floor().sequence, before.sequence + 1);
    assert_eq!(f.revision(), revision);
    assert_eq!(f.c.store.state.sessions, sessions);
    assert_eq!(f.c.store.state.entitlements, entitlements);
    assert_eq!(f.c.next_idle_expiry_ms(), None);
    let after = f.c.floor();
    f.c.process_idle_expiry(at(960_000)).unwrap();
    assert_eq!(f.c.floor(), after);
    let mut f = f.reopen();
    assert!(f.c.session_actor(&handle, "test-app", "idle-session", 1, at(300_000)).is_err());
}
#[test]
fn local_session_and_finite_admission_crossings_are_retained_without_renewal() {
    for finite in [true, false] {
        let mut f = Fixture::new();
        f.act(Mutation::ApplicationGeneration { application:"idle-local".into(), generation:1 }).unwrap();
        let mut binding = f.binding("idle-local-read", &f.owner, &["identity.self", "inventory.read"], &[]);
        binding["resource"] = json!({"kind":"host","host_ref":"host-a","host_generation":"1","include_descendants":false});
        f.act(Mutation::AssignAccess { binding }).unwrap();
        f.act(Mutation::AdmitLocalApplication { admission:LocalAdmissionRequest {
            id:"idle-admission".into(),application:"idle-local".into(),application_generation:1,
            peer_uid:peer().uid+1,principal:f.owner.clone(),access_binding:"idle-local-read".into(),
            expires_ms:if finite {Some(100_000)} else {None},
            validity:if finite {None} else {Some(climax_contracts::validity::Validity::UntilRevoked {})},
            max_session_ms:30_000,owner_connection:None,
        }}).unwrap();
        assert_eq!(f.c.next_idle_expiry_ms(), if finite {Some(100_000)} else {None});
        let request = SessionRequest { request_id:"idle-session".into(),expected_revision:f.revision(),
            application:"idle-local".into(),application_session:"idle-local-session".into(),
            session_generation:1,frontend_expires_ms:90_000 };
        let handle = f.c.issue_local_session(&LocalPeer { uid:peer().uid+1 }, 1, request, clock()).unwrap().1.unwrap();
        assert_eq!(f.c.next_idle_expiry_ms(), Some(40_000));
        let before = f.c.floor();
        let revision = f.revision();
        let sessions = f.c.store.state.sessions.clone();
        f.c.process_idle_expiry(at(45_000)).unwrap();
        assert_eq!(f.c.floor().sequence, before.sequence+1);
        assert_eq!(f.revision(), revision);
        assert_eq!(f.c.store.state.sessions, sessions);
        assert_eq!(f.c.next_idle_expiry_ms(), if finite {Some(100_000)} else {None});
        if finite {
            let before = f.c.floor();
            f.c.process_idle_expiry(at(110_000)).unwrap();
            assert_eq!(f.c.floor().sequence, before.sequence+1);
            assert_eq!(f.c.next_idle_expiry_ms(), None);
        }
        let mut f = f.reopen();
        assert!(f.c.session_actor(&handle, "idle-local", "idle-local-session", 1, at(30_000)).is_err());
    }
}
#[tokio::test]
async fn legacy_ack_keeps_original_expiry_behavior_and_live_highwater() {
    let mut idle = Idle::new(true).await;
    let target = idle.target();
    idle.f.c.issuance(&target, 130_000, at(100_000)).unwrap();
    let publication = idle.f.c.host_publication(idle.server.peer(), "host-a", at(140_000)).unwrap();
    let head = PolicyHead::from_publication(&publication).unwrap();
    let acknowledgement = idle.host_key.sign(HOST_ACK_DOMAIN, &HostApplication {
        schema:"climax.host-application/1".into(),authority_id:head.authority_id,
        authority_generation:head.authority_generation,target:head.target,
        revision:head.control_revision,digest:head.update_digest,observed_ms:140_000,expires_ms:160_000,
    }).unwrap();
    let before = idle.f.c.floor();
    idle.f.c.validate_host_peer(idle.server.peer(), "host-a").unwrap();
    idle.f.c.acknowledge("host-a", &acknowledgement, at(140_000)).unwrap();
    assert_eq!(idle.f.c.floor(), before, "v1 acknowledgement must not acquire the broader idle-v2 expiry path");
    assert_eq!(idle.f.c.store.state.last_now_ms, 100_000);
    assert_eq!(idle.head(120_000), Err("untrusted_time"), "the live highwater still advances on the original v1 operation");
}
#[tokio::test]
async fn bounded_offline_disarms_new_semantic_scheduler_until_native_online_commit() {
    let mut idle = Idle::new(true).await;
    let target = idle.target();
    idle.f.c.issuance(&target, 130_000, at(100_000)).unwrap();
    idle.f.act_at(Mutation::SetMode { mode:Mode::BoundedOffline,offline_window_ms:60_000 }, at(100_000)).unwrap();
    assert_eq!(idle.f.c.next_idle_expiry_ms(), None);
    let before = idle.f.c.floor();
    idle.f.c.process_idle_expiry(at(140_000)).unwrap();
    assert_eq!(idle.f.c.floor(), before);
    idle.f.act_at(Mutation::SetMode { mode:Mode::Online,offline_window_ms:60_000 }, at(140_000)).unwrap();
    idle.apply(140_000);
    assert!(idle.head(140_000).unwrap().is_some());
    assert!(idle.f.c.store.state.last_now_ms >= 130_000);
}
#[tokio::test]
async fn authenticated_credential_registration_is_duplicate_write_silent_and_not_an_evidence_peak() {
    let mut idle = Idle::new(true).await;
    let before = idle.f.c.floor();
    let revision = idle.f.revision();
    assert_eq!(idle.f.c.next_idle_expiry_ms(), None);
    for now in 10_000..10_100 {
        idle.f.c.register_idle_credential_expiry(idle.server.peer(), "host-a", 13_000, at(now)).unwrap();
    }
    assert_eq!(idle.f.c.floor(), before);
    assert_eq!(idle.f.revision(), revision);
    assert_eq!(idle.f.c.store.state.hosts["host-a"].last_evidence_expiry_ms, None);
    assert_eq!(idle.f.c.next_idle_expiry_ms(), Some(13_000));
    assert!(idle.head(12_000).unwrap().is_some());
    assert_eq!(idle.f.c.floor(), before);
}
#[tokio::test]
async fn registered_credential_expiry_survives_stream_close_and_offline_transition_once() {
    let mut idle = Idle::new(true).await;
    idle.f.c.register_idle_credential_expiry(idle.server.peer(), "host-a", 13_000, at(10_000)).unwrap();
    idle.f.act(Mutation::SetMode { mode:Mode::BoundedOffline,offline_window_ms:60_000 }).unwrap();
    assert_eq!(idle.f.c.next_idle_expiry_ms(), Some(13_000));
    let Idle { mut f, host, server, .. } = idle;
    drop(host);
    drop(server);
    let before = f.c.floor();
    let revision = f.revision();
    f.c.process_idle_expiry(at(14_000)).unwrap();
    assert_eq!(f.c.floor().sequence, before.sequence+1);
    assert_eq!(f.revision(), revision);
    assert_eq!(f.c.next_idle_expiry_ms(), None);
    assert!(f.c.idle_credential_expiries.is_empty());
    let after = f.c.floor();
    f.c.process_idle_expiry(at(15_000)).unwrap();
    assert_eq!(f.c.floor(), after);
    let mut f = f.reopen();
    assert_eq!(f.c.process_idle_expiry(at(12_000)), Err("untrusted_time"));
}
#[tokio::test]
async fn credential_deadline_capacity_fails_closed_and_crossings_reclaim_slots() {
    let mut idle = Idle::new(true).await;
    let before = idle.f.c.floor();
    for index in 0..32 {
        idle.f.c.register_idle_credential_expiry(idle.server.peer(), "host-a", 20_000+index*1_000, at(10_000)).unwrap();
    }
    assert_eq!(idle.f.c.idle_credential_expiries.len(), 32);
    assert_eq!(idle.f.c.floor(), before);
    idle.f.c.register_idle_credential_expiry(idle.server.peer(), "host-a", 20_000, at(10_000)).unwrap();
    assert_eq!(idle.f.c.register_idle_credential_expiry(idle.server.peer(), "host-a", 60_000, at(10_000)), Err("backpressure"));
    assert_eq!(idle.f.c.floor(), before);
    assert!(!idle.f.c.idle_credential_expiries.contains(&60_000));
    idle.f.c.register_idle_credential_expiry(idle.server.peer(), "host-a", 60_000, at(20_000)).unwrap();
    assert_eq!(idle.f.c.floor().sequence, before.sequence+1);
    assert_eq!(idle.f.c.idle_credential_expiries.len(), 32);
    assert_eq!(idle.f.c.next_idle_expiry_ms(), Some(21_000));
}
#[tokio::test]
async fn unobserved_live_credential_deadline_is_not_a_new_durable_ledger() {
    let mut idle = Idle::new(true).await;
    let before = idle.f.c.floor();
    idle.f.c.register_idle_credential_expiry(idle.server.peer(), "host-a", 13_000, at(10_000)).unwrap();
    assert_eq!(idle.f.c.next_idle_expiry_ms(), Some(13_000));
    idle.f = idle.f.reopen();
    assert!(idle.f.c.idle_credential_expiries.is_empty());
    assert_eq!(idle.f.c.next_idle_expiry_ms(), None);
    assert_eq!(idle.f.c.floor(), before);
    // A fresh real TLS handshake must still validate current credentials. This
    // test makes no guarantee about a failed-handshake restart clock floor.
}
#[tokio::test]
async fn credential_registration_rejects_foreign_peer_and_invalid_deadline() {
    let mut idle = Idle::new(true).await;
    let before = idle.f.c.floor();
    assert_eq!(idle.f.c.register_idle_credential_expiry(idle.host.peer(), "host-a", 13_000, at(10_000)), Err("authentication"));
    assert_eq!(idle.f.c.register_idle_credential_expiry(idle.server.peer(), "host-a", 0, at(10_000)), Err("schema_invalid"));
    assert!(idle.f.c.idle_credential_expiries.is_empty());
    assert_eq!(idle.f.c.floor(), before);
}
