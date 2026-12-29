//! Source-only regressions: real Authority issuance, signed resolution and
//! broker adoption. Private proof-budget tests are labelled separately below.
use super::*;
use climax_broker::store::Operation as StoredOperation;
use climax_host_channel::{Signed, continuity::{Answer, Outcome, Query, DOMAIN, LEGACY_DOMAIN, INDEXED_DOMAIN}, online::Publication};

const APP: &str = "prospective-owner";
const LEGACY: &str = "legacy-family";
const FRESH: &str = "fresh-family";

struct Coexistence { online: Online, connection: OwnerConnection, certificates: tls::Certificates, frontend_deadline: u64 }
impl Coexistence {
    fn enable_v1_fixture(&mut self) {
        let s = &mut self.online;
        assert!(s.f.c.store.state.sessions.is_empty(), "frozen v1 requires an empty session history");
        let expected = s.f.revision();let principal = s.f.owner.clone();
        let mut candidate = s.f.c.candidate(s.clock()).unwrap();
        candidate.session_continuity_revision = Some(candidate.installation.control_revision);
        assert!(candidate.session_continuity_version.is_none());
        let digest = ControlAuthority::body("mutation", &Mutation::EnableSessionContinuity).unwrap();
        // Test-only representation of the FROZEN v1 mutation, through the real
        // native writer/signing/receipt boundary and its explicit /1 admission.
        // No v2 state is downgraded; no production hook or stored row is patched.
        s.f.c.commit(candidate, &principal, "v1-fixture-enable", expected, &digest, vec![]).unwrap();
    }
    async fn new() -> Self {
        Self::new_with_clock_and_key(10_000,SigningKey::ephemeral().unwrap()).await
    }
    async fn new_with_clock_and_key(now: u64, key: SigningKey) -> Self {
        let (mut s, certificates) = Online::setup_with_format_and_key("restricted", now, true, key).await;
        let time=Time {now_ms:now,uncertainty_ms:0};
        s.f = s.f.admitted();
        s.f.act_at(Mutation::ApplicationGeneration { application: APP.into(), generation: 1 },time).unwrap();
        let mut binding = s.f.binding(APP, &s.f.owner, &["identity.self"], &[]);
        binding["resource"] = s.f.c.store.state.access["execution"]["resource"].clone();
        s.f.act_at(Mutation::AssignAccess { binding },time).unwrap();
        let connection = OwnerConnection { provider: None, connection_id: None, generation: None,
            schema: "climax.owner-connection/3".into(), tunnel_id: "tunnel_fixture".into(),
            app_id: APP.into(), boundary_ref: "stdio".into(), context_digest: "a".repeat(64) };
        s.f.act_at(Mutation::AdmitLocalApplication { admission: LocalAdmissionRequest {
            id: APP.into(), application: APP.into(), application_generation: 1,
            peer_uid: peer().uid + 1, principal: s.f.owner.clone(), access_binding: APP.into(),
            expires_ms: Some(now + 90_000), validity: None, max_session_ms: 30_000,
            owner_connection: Some(connection.clone()),
        }},time).unwrap();
        Self { online: s, connection, certificates, frontend_deadline: now + 50_000 }
    }
    fn request(&self, family: &str, generation: u64) -> SessionRequest {
        SessionRequest { request_id: format!("{family}-{generation}"), expected_revision: self.online.f.revision(),
            application: APP.into(), application_session: family.into(), session_generation: generation,
            frontend_expires_ms: self.frontend_deadline }
    }
    fn issue(&mut self, family: &str, generation: u64) -> Actor {
        let request = self.request(family, generation);
        let s = &mut self.online;
        let handle = s.f.c.issue_connection_session(&LocalPeer { uid: peer().uid + 1 }, 1,
            request, Some(&self.connection), s.clock()).expect("real issuance prerequisite").1.unwrap();
        s.f.c.session_actor(&handle, APP, family, generation, s.clock()).expect("issued actor authenticates")
    }
    async fn work(&mut self, actor: &Actor, key: &str) -> (Value, StoredOperation) {
        self.work_on_owner(actor, key, false).await
    }
    async fn work_on_owner(&mut self, actor: &Actor, key: &str, second_supervisor: bool) -> (Value, StoredOperation) {
        self.adopt().await;
        let s = &mut self.online;
        s.refresh_request();s.request["retry"]["key"] = json!(key);
        let request = n::Record::from_value(s.request.clone(), "public-request").unwrap();
        let evidence = s.f.c.authorize_execution(actor, &request, None, None, s.clock()).unwrap();
        if second_supervisor {
            let before = s.b.store().snapshot().unwrap();
            let retry = n::Record::from_value(s.request["retry"].clone(), "retry_identity").unwrap();
            let attempt = s.b.admit_online(s.rev(), &retry, &canonical(&s.request).unwrap(),
                &evidence, &s.material, s.time());
            assert!(matches!(attempt, Err("physical_owner_busy")));
            assert_eq!(s.b.store().snapshot().unwrap(), before);

            // The two family proofs need concurrent retained operations. Give the
            // second one a distinct fixture Supervisor while preserving the first
            // original and its still-live permit, including its physical identity.
            s.material.components["supervisor"]["store_uuid"] = json!("second-physical-store");
        }
        let owner = s.admit(&evidence);
        s.b.issue_online(s.rev(), &owner, key, key, s.time().now_ms + 10_000, &s.material, s.time()).unwrap();
        let snapshot = s.b.store().snapshot().unwrap();
        let operation = snapshot.operations().get(owner["operation_id"].as_str().unwrap()).unwrap().clone();
        assert_eq!(operation.attempts().len(), 1);
        assert!(!operation.cancel_requested() && !operation.terminal());
        (owner, operation)
    }
    async fn resolution(&mut self) -> (Publication, Query, Signed, Answer) {
        let s = &mut self.online;
        let publication = recovery_view(s).await;
        let query = s.b.retained_session_query(&publication, s.host.peer(), s.time(), s.time().now_ms + 5_000)
            .unwrap().unwrap();
        let signed = s.f.c.resolve_retained_sessions(s.server.peer(), "host-a", &query, s.clock()).unwrap();
        let version = s.f.c.store.state.session_continuity_version.unwrap_or(1);
        let answer: Answer = signed.verify(match version { 3 => INDEXED_DOMAIN, 2 => DOMAIN, _ => LEGACY_DOMAIN }, &s.f.key.public_key()).unwrap();
        match version {
            3 => answer.verify_indexed(&query, s.host.peer().binding(), 0, s.time()).unwrap(),
            2 => answer.verify(&query, s.host.peer().binding(), 0, s.time()).unwrap(),
            _ => answer.verify_legacy(&query, s.host.peer().binding(), 0, s.time()).unwrap(),
        }
        (publication, query, signed, answer)
    }
    fn apply(&mut self, publication: &Publication, query: &Query, signed: &Signed) {
        let s = &mut self.online;
        let ack = s.b.apply_native_policy_with_resolution(s.rev(), publication, None, s.host.peer(), &s.host_key,
            s.time(), Some((query, signed))).unwrap();
        s.f.c.acknowledge("host-a", &ack, s.clock()).unwrap();
    }
    async fn adopt(&mut self) {
        let (publication, query, signed, _) = self.resolution().await;
        self.apply(&publication, &query, &signed);
    }
    fn retained(&self, owner: &Value, original: &StoredOperation, cancelled: bool) {
        let snapshot = self.online.b.store().snapshot().unwrap();
        let actual = snapshot.operations().get(owner["operation_id"].as_str().unwrap()).unwrap();
        assert_eq!(actual.plan().value()["owner"], *owner);
        assert_eq!(actual.plan(), original.plan());assert_eq!(actual.t0(), original.t0());
        assert_eq!(actual.attempts(), original.attempts(), "no new attempt or fabricated receipt");
        assert_eq!(actual.cancel_requested(), cancelled);assert!(!actual.terminal());
    }
}

#[tokio::test]
async fn prospective_activation_and_fresh_family_renewal_preserve_legacy_and_fresh_work() {
    let mut f = Coexistence::new().await;
    let legacy = f.issue(LEGACY, 1);
    let (old_owner, old_work) = f.work(&legacy, "legacy-work").await;
    let before = f.online.f.c.store.state.clone();
    f.online.f.act(Mutation::EnableSessionContinuity).unwrap();
    let state = &f.online.f.c.store.state;
    assert_eq!(state.sessions, before.sessions);
    for field in ["members", "links", "profiles", "access", "entitlements", "credentials", "local_credential_generation"] {
        assert_eq!(state.policy()[field], before.policy()[field], "activation changed {field}");
    }
    for (key, receipt) in &before.results { assert_eq!(state.results.get(key), Some(receipt)); }
    assert!(!f.online.f.c.session_continuity_available(&legacy, f.online.clock()));
    f.adopt().await;
    f.retained(&old_owner, &old_work, false);

    let fresh = f.issue(FRESH, 1);
    assert!(f.online.f.c.session_continuity_available(&fresh, f.online.clock()), "genuine post-fence family positive control");
    let (new_owner, new_work) = f.work_on_owner(&fresh, "fresh-work", true).await;
    f.retained(&old_owner, &old_work, false);
    f.online.material.now.set(11_000);
    let renewed = f.issue(FRESH, 2);
    assert!(f.online.f.c.session_continuity_available(&renewed, f.online.clock()));
    let original_actor = &new_work.plan().value()["authority"]["actor"];
    let reference = original_actor["application"]["session_ref"].as_str().unwrap();
    let (publication, query, signed, answer) = f.resolution().await;
    assert_eq!(query.actors, vec![original_actor.clone()], "only the missing fresh original needs the exception");
    assert_eq!(answer.outcomes.get(reference), Some(&Outcome::Renewed { issued_ms: 10_000, expires_ms: 40_000 }));
    f.apply(&publication, &query, &signed);
    f.retained(&old_owner, &old_work, false);f.retained(&new_owner, &new_work, false);

    // Exact individual revocation stays authoritative even after a successful
    // same-family proof. It cannot revoke the unrelated legacy family.
    let verifier = f.online.f.c.store.state.sessions.values().find(|s|
        s.application_session == FRESH && s.session_generation == 1).unwrap().verifier.clone();
    f.online.f.act_at(Mutation::RevokeSession { verifier }, f.online.clock()).unwrap();
    let (publication, query, signed, answer) = f.resolution().await;
    assert_eq!(answer.outcomes.get(reference), Some(&Outcome::Unknown));
    f.apply(&publication, &query, &signed);
    f.retained(&old_owner, &old_work, false);f.retained(&new_owner, &new_work, true);
}

#[tokio::test]
async fn legacy_family_renewed_after_fence_never_acquires_continuity() {
    let mut f = Coexistence::new().await;
    let legacy = f.issue(LEGACY, 1);
    f.online.f.act(Mutation::EnableSessionContinuity).unwrap();
    assert!(!f.online.f.c.session_continuity_available(&legacy, f.online.clock()));
    let second = f.issue(LEGACY, 2);
    let fence = f.online.f.c.store.state.session_continuity_revision.unwrap();
    assert!(f.online.f.c.store.state.sessions.values().any(|s|
        s.application_session == LEGACY && s.session_generation == 2 && s.creation_revision > fence));
    assert!(!f.online.f.c.session_continuity_available(&second, f.online.clock()), "row creation is not family genesis");
    let (owner, original) = f.work(&second, "legacy-renewed-work").await;
    f.issue(LEGACY, 3);
    let actor = &original.plan().value()["authority"]["actor"];
    let (publication, query, signed, answer) = f.resolution().await;
    assert_eq!(query.actors, vec![actor.clone()], "real missing-credential path is exercised");
    assert_eq!(answer.outcomes.get(actor["application"]["session_ref"].as_str().unwrap()), Some(&Outcome::Unknown));
    f.apply(&publication, &query, &signed);
    f.retained(&owner, &original, true);
}

#[tokio::test]
async fn prospective_private_issuance_guard_rejects_incomplete_and_over_capacity_proof() {
    let mut f = Coexistence::new().await;
    f.online.f.act(Mutation::EnableSessionContinuity).unwrap();
    let actor = f.issue(FRESH, 1);
    assert!(f.online.f.c.session_continuity_available(&actor, f.online.clock()));
    let request = f.request(FRESH, 2);
    let state = &f.online.f.c.store.state;
    let floor = f.online.f.c.floor();
    let before = encode(state).unwrap();
    let guard = |state: &State, limit, milliseconds| {
        let rows: Vec<_> = state.sessions.values().filter(|s|
            s.application == request.application && s.application_session == request.application_session).collect();
        let origin = rows.iter().map(|s| s.creation_revision).min().unwrap_or(u64::MAX);
        let current = rows.into_iter().filter(|s| s.revocation_revision.is_none()).max_by_key(|s| s.session_generation);
        super::super::super::continuity::require_safe_family_renewal(state, origin, current,
            f.online.clock(), &mut super::super::super::continuity::Budget::new(limit, milliseconds))
    };
    // Production guard with a smaller PRIVATE budget, not a forged evaluator
    // result or thousands of synthetic retained operations.
    let next_scan = 2 * (state.sessions.len() + 1) + state.results.len() + 1;
    guard(state, next_scan, 100).expect("complete real issuance/receipt proof at the count boundary");
    assert_eq!(guard(state, next_scan - 1, 100), Err("backpressure"));
    assert_eq!(guard(state, 0, 100), Err("backpressure"));
    assert_eq!(guard(state, next_scan, 0), Err("backpressure"));
    let mut missing = state.clone();
    let issuance = missing.sessions.values().find(|s| s.application_session == FRESH).unwrap().creation_revision;
    missing.results.retain(|_, r| r.committed_revision != issuance);
    assert_eq!(guard(&missing, next_scan, 100), Err("backpressure"), "detached missing-receipt guard input cannot rotate");
    assert_eq!(encode(state).unwrap(), before);assert_eq!(f.online.f.c.floor(), floor);
}

#[tokio::test]
async fn v1_retained_work_survives_new_reader_until_explicit_v2_upgrade() {
    let mut f = Coexistence::new().await;f.enable_v1_fixture();
    f.online.f = f.online.f.reopen(); // Real signed /1 history, not a detached image classification.
    assert!(f.online.f.c.store.state.session_continuity_version.is_none());
    let original_actor = f.issue(FRESH, 1);
    let (owner, original) = f.work(&original_actor, "v1-retained-work").await;
    f.online.material.now.set(11_000);f.issue(FRESH, 2);
    let (publication, query, signed, answer) = f.resolution().await;
    let reference = original.plan().value()["authority"]["actor"]["application"]["session_ref"].as_str().unwrap();
    assert_eq!(answer.schema, LEGACY_DOMAIN);
    assert_eq!(answer.outcomes.get(reference), Some(&Outcome::Renewed { issued_ms: 10_000, expires_ms: 40_000 }));
    f.apply(&publication, &query, &signed);f.retained(&owner, &original, false);
    assert!(f.online.view().get("session_continuity_version").is_none(), "v1 observation cannot implicitly adopt v2");
    let fence = f.online.f.c.store.state.session_continuity_revision;

    let (publication, query, _, answer) = f.resolution().await;
    // Exact negative representation of the reviewed defect, not a fabricated
    // positive fact: authenticated new-domain Unknown loses the admitted fence.
    let mut lost = answer;lost.schema = DOMAIN.into();lost.fence_revision = None;
    lost.outcomes.values_mut().for_each(|outcome| *outcome = Outcome::Unknown);
    let signed = f.online.f.key.sign(DOMAIN, &lost).unwrap();
    let s = &mut f.online;let before = s.b.store().snapshot().unwrap();
    assert_eq!(s.b.apply_native_policy_with_resolution(s.rev(), &publication, None, s.host.peer(),
        &s.host_key, s.time(), Some((&query, &signed))).unwrap_err(), "session_continuity_required");
    assert_eq!(s.b.store().snapshot().unwrap(), before, "incompatible application is rejected before selection/cancellation");
    f.retained(&owner, &original, false);

    f.online.f.act_at(Mutation::EnableSessionContinuity, f.online.clock()).unwrap(); // Explicit admitted owner mutation.
    assert_eq!(f.online.f.c.store.state.session_continuity_revision, fence);
    f.adopt().await;f.retained(&owner, &original, false);
    assert_eq!(f.online.view()["session_continuity_version"], 2);
    let (publication, query, _, mut legacy) = f.resolution().await;
    legacy.schema = LEGACY_DOMAIN.into();
    let signed = f.online.f.key.sign(LEGACY_DOMAIN, &legacy).unwrap();
    let s = &mut f.online;let before = s.b.store().snapshot().unwrap();
    assert_eq!(s.b.apply_native_policy_with_resolution(s.rev(), &publication, None, s.host.peer(),
        &s.host_key, s.time(), Some((&query, &signed))).unwrap_err(), "unsupported_downgrade");
    assert_eq!(s.b.store().snapshot().unwrap(), before);
    f.retained(&owner, &original, false);
}

#[path = "indexed_continuity_tests.rs"]
mod indexed;

#[tokio::test]
async fn legacy_and_new_issuance_classification_does_not_consume_continuity_budget() {
    let mut f = Coexistence::new().await;f.issue(LEGACY, 1);
    f.online.f.act(Mutation::EnableSessionContinuity).unwrap();
    let state = &f.online.f.c.store.state;
    let legacy = state.sessions.values().find(|s| s.application_session == LEGACY).unwrap();
    let mut exhausted = super::super::super::continuity::Budget::new(0, 0);
    super::super::super::continuity::require_safe_family_renewal(state, legacy.creation_revision, Some(legacy),
        f.online.clock(), &mut exhausted).expect("classified legacy rotation needs no continuity proof budget");
    super::super::super::continuity::require_safe_family_renewal(state, u64::MAX, None,
        f.online.clock(), &mut exhausted).expect("classified new key revokes no predecessor and needs no proof budget");
    f.issue(LEGACY, 2); // Actual ordinary issuance uses the existing complete replacement loop.
    let fresh = f.issue(FRESH, 1);
    assert!(f.online.f.c.session_continuity_available(&fresh, f.online.clock()));
}

#[tokio::test]
async fn explicit_indexed_migration_requirement_is_precommit_and_preserves_negative_lifecycle() {
    let mut f = Coexistence::new().await;
    let legacy = f.issue(LEGACY, 1);
    let (owner, original) = f.work(&legacy, "migration-retained-original").await;
    let (publication, query, signed, _) = f.resolution().await;
    let s = &mut f.online;
    let before = s.b.store().snapshot().unwrap();
    assert_eq!(s.b.apply_native_policy_with_required_continuity(s.rev(), &publication, None,
        s.host.peer(), &s.host_key, s.time(), Some((&query, &signed)), Some(3)).unwrap_err(), "indexed_continuity_required");
    assert_eq!(s.b.store().snapshot().unwrap(), before, "real legacy answer cannot mutate a required3 selection");
    f.retained(&owner, &original, false);

    f.online.f.act(Mutation::EnableIndexedSessionContinuity).unwrap();
    let (publication, query, signed, answer) = f.resolution().await;
    assert_eq!(answer.schema, INDEXED_DOMAIN);
    let s = &mut f.online;
    let ack = s.b.apply_native_policy_with_required_continuity(s.rev(), &publication, None,
        s.host.peer(), &s.host_key, s.time(), Some((&query, &signed)), Some(3)).unwrap();
    s.f.c.acknowledge("host-a", &ack, s.clock()).unwrap();
    assert_eq!(s.view()["session_continuity_version"], 3);
    assert_eq!(s.view()["session_continuity_revision"].as_u64(), answer.fence_revision);
    f.retained(&owner, &original, false);

    f.online.f.act(Mutation::EnterMaintenance { reason: "reviewed-negative-lifecycle".into() }).unwrap();
    let s = &mut f.online;
    let negative = recovery_view(s).await;
    s.b.apply_native_policy_with_required_continuity(s.rev(), &negative, None,
        s.host.peer(), &s.host_key, s.time(), None, Some(3)).unwrap();
    f.retained(&owner, &original, true);
}

#[path = "real_adapter_migration_tests.rs"]
mod real_adapter_migration;


#[path = "resolve_diagnostic_tests.rs"]
mod resolve_diagnostic_tests;

#[tokio::test]
async fn indexed_retry_owner_preview_requires_and_verifies_resolution_without_writes() {
    use climax_host_channel::retry_owner::Query as RetryQuery;
    let mut f=Coexistence::new().await;
    let actor=f.issue(LEGACY,1);
    f.online.request["retry"]["namespace"]=json!("configured-command");
    let (owner,original)=f.work(&actor,"indexed-retry-owner-original").await;
    let mut read=f.online.f.binding("indexed-retry-read",&f.online.f.owner,&["operation.read"],&[]);
    read["resource"]=json!({"kind":"operation","owner":owner});
    read["initiator"]=json!("self");
    f.online.f.act(Mutation::AssignAccess{binding:read}).unwrap();
    f.online.f.act(Mutation::EnableIndexedSessionContinuity).unwrap();
    f.adopt().await;
    let (publication,proof,signed,answer)=f.resolution().await;
    let s=&mut f.online;
    assert_eq!(s.view()["session_continuity_version"],3);
    let selector=&s.request["retry"];
    let query:RetryQuery=serde_json::from_value(json!({"schema":"climax.retry-owner-query/1",
        "request_id":"indexed-retry-owner-lookup","target":s.view()["trust"]["target"],
        "selector":{"scope":selector["scope"],"namespace":selector["namespace"],"key":selector["key"]},
        "expected_subject":null})).unwrap();
    let admission=s.f.c.authorize_retry_query(&actor,&query,s.clock()).unwrap();
    let before=s.b.store().snapshot().unwrap();
    assert_eq!(s.b.retry_owner_recovery(&query,&admission,&publication,None,s.host.peer(),&s.host_key,s.time()).unwrap_err(),"session_continuity_required");
    let found=s.b.retry_owner_recovery_with_resolution(&query,&admission,&publication,None,s.host.peer(),
        &s.host_key,s.time(),Some((&proof,&signed))).unwrap();
    assert_eq!(found["state"],"existing");
    let mut absent=query.clone();absent.selector.key="indexed-retry-owner-absent".into();
    let absent_admission=s.f.c.authorize_retry_query(&actor,&absent,s.clock()).unwrap();
    assert_eq!(s.b.retry_owner_recovery_with_resolution(&absent,&absent_admission,&publication,None,s.host.peer(),
        &s.host_key,s.time(),Some((&proof,&signed))).unwrap(),json!({"state":"unconfirmed","owner":null}));
    let mut altered=proof.clone();altered.nonce="f".repeat(64);
    assert!(s.b.retry_owner_recovery_with_resolution(&query,&admission,&publication,None,s.host.peer(),
        &s.host_key,s.time(),Some((&altered,&signed))).is_err());
    let floor=s.b.observed_continuity_floor();
    assert!(floor>0,"fixture must have an observed continuity floor");
    let mut lower=answer.clone();
    lower.floor_sequence=floor-1;
    lower.protected_head.as_mut().unwrap().sequence=floor-1;
    let lower_signed=s.f.key.sign(INDEXED_DOMAIN,&lower).unwrap();
    assert!(s.b.retry_owner_recovery_with_resolution(&query,&admission,&publication,None,s.host.peer(),
        &s.host_key,s.time(),Some((&proof,&lower_signed))).is_err(),"signed answer below live floor must be rejected");
    let foreign=SigningKey::ephemeral().unwrap().sign(INDEXED_DOMAIN,&answer).unwrap();
    assert!(s.b.retry_owner_recovery_with_resolution(&query,&admission,&publication,None,s.host.peer(),
        &s.host_key,s.time(),Some((&proof,&foreign))).is_err());
    let expired=az::Time { now_ms: proof.deadline_ms + 1, skew_ms: 0 };
    assert!(s.b.retry_owner_recovery_with_resolution(&query,&admission,&publication,None,s.host.peer(),
        &s.host_key,expired,Some((&proof,&signed))).is_err());
    assert_eq!(s.b.store().snapshot().unwrap(),before,"recovery lookup changed durable owner history");
    f.retained(&owner,&original,false);
}

#[tokio::test]
async fn active_access_projection_real_admission_error_and_expiry_parity() {
    let mut f=Coexistence::new().await;
    let time=f.online.clock();
    f.online.f.act_at(Mutation::EnableIndexedSessionContinuity,time).unwrap();
    f.issue("active-projection-admission",1);
    let compare=|f:&Coexistence,time:Time| {
        let state=&f.online.f.c.store.state;
        let session=state.sessions.values().find(|s|s.application_session=="active-projection-admission").unwrap();
        let index=f.online.f.c.store.lineage_index().unwrap();
        let old=super::super::super::local_session::current_admission(state,APP,time).map(|a|a.request.id.clone());
        let new=index.eligible(state,session,time).map(|a|a.request.id.clone());
        assert_eq!(new,old,"same current-admission error and evaluation order");
        new
    };
    assert_eq!(compare(&f,f.online.clock()),Ok(APP.into()));
    let late=Time{now_ms:110_000,uncertainty_ms:0};
    assert_eq!(compare(&f,late),Err("expired"));
    let time=f.online.clock();
    f.online.f.act_at(Mutation::RevokeAccess{binding:APP.into()},time).unwrap();
    assert_eq!(compare(&f,time),Err("authentication"));
    // Revocation must precede expiry exactly as in the original predicate.
    assert_eq!(compare(&f,late),Err("authentication"));
}

#[path = "resolve_custody_budget_tests.rs"]
mod resolve_custody_budget_tests;
