//! Real signed owner fixtures only. These tests author cancellation semantics,
//! not physical execution or a successful runtime qualification.
use super::*;
use climax_broker::store::Operation as StoredOperation;
use climax_host_channel::{Signed, continuity::{Answer, Outcome, Query, DOMAIN}, online::Publication};

const APP: &str = "negative-renewal-owner";
const ADMISSION: &str = "negative-renewal-admission";

struct RenewedWork {
    online: Online,
    owner: Value,
    original: StoredOperation,
    original_actor: Value,
    renewed_actor: Value,
}
impl RenewedWork {
    async fn new() -> Self {
        let (mut s, _) = Online::setup_with_format("restricted", 10_000, true).await;
        s.f = s.f.admitted();
        s.f.act(Mutation::EnableSessionContinuity).expect("fixture: prospective fence");
        s.f.act(Mutation::ApplicationGeneration { application: APP.into(), generation: 1 })
            .expect("fixture: application generation");
        let mut binding = s.f.binding(APP, &s.f.owner, &["identity.self"], &[]);
        binding["resource"] = s.f.c.store.state.access["execution"]["resource"].clone();
        s.f.act(Mutation::AssignAccess { binding }).expect("fixture: separate session admission binding");
        let connection = OwnerConnection { provider: None, connection_id: None, generation: None,
            schema: "climax.owner-connection/3".into(), tunnel_id: "tunnel_fixture".into(),
            app_id: APP.into(), boundary_ref: "stdio".into(), context_digest: "a".repeat(64) };
        s.f.act(Mutation::AdmitLocalApplication { admission: LocalAdmissionRequest {
            id: ADMISSION.into(), application: APP.into(), application_generation: 1,
            peer_uid: peer().uid + 1, principal: s.f.owner.clone(), access_binding: APP.into(),
            expires_ms: Some(100_000), validity: None, max_session_ms: 30_000,
            owner_connection: Some(connection.clone()),
        }}).expect("fixture: genuine native admission");
        let request = SessionRequest { request_id: "negative-login-1".into(),
            expected_revision: s.f.revision(), application: APP.into(),
            application_session: "negative-same-family".into(), session_generation: 1,
            frontend_expires_ms: 60_000 };
        let handle = s.f.c.issue_connection_session(&LocalPeer { uid: peer().uid + 1 }, 1,
            request, Some(&connection), s.clock()).expect("fixture: original real issuance").1.unwrap();
        let actor = s.f.c.session_actor(&handle, APP, "negative-same-family", 1, s.clock())
            .expect("fixture: original session authenticates");
        s.publish().await;
        s.refresh_request();
        let request = n::Record::from_value(s.request.clone(), "public-request").unwrap();
        let evidence = s.f.c.authorize_execution(&actor, &request, None, None, s.clock())
            .expect("fixture: original genuine execution grant");
        let owner = s.admit(&evidence);
        s.b.issue_online(s.rev(), &owner, "negative-attempt", "negative-nonce", 20_000,
            &s.material, s.time()).expect("fixture: actual issued T1");
        climax_contracts::schema::validate(&owner,"owner").expect("fixture: admitted owner schema");
        let snapshot = s.b.store().snapshot().unwrap();
        let original = snapshot.operations().get(owner["operation_id"].as_str().unwrap())
            .expect("fixture: original operation retained").clone();
        assert_eq!(original.plan().value()["owner"],owner,"fixture: exact original owner binding");
        let original_actor = original.plan().value()["authority"]["actor"].clone();
        assert_eq!(original.plan().value()["bounds"]["interruption"], "cancel_on_revoke");
        assert_eq!(original.attempts().len(), 1);
        assert!(original.attempts()[0].receipt().is_none());
        assert!(!original.cancel_requested() && !original.terminal());

        s.material.now.set(11_000);
        let request = SessionRequest { request_id: "negative-login-2".into(),
            expected_revision: s.f.revision(), application: APP.into(),
            application_session: "negative-same-family".into(), session_generation: 2,
            frontend_expires_ms: 60_000 };
        let handle = s.f.c.issue_connection_session(&LocalPeer { uid: peer().uid + 1 }, 1,
            request, Some(&connection), s.clock()).expect("fixture: real same-family renewal").1.unwrap();
        let renewed = s.f.c.session_actor(&handle, APP, "negative-same-family", 2, s.clock()).unwrap();
        let renewed_actor = s.f.c.online_actor(&renewed, s.clock()).unwrap();
        assert_eq!(renewed_actor["subject"], original_actor["subject"]);
        assert_eq!(renewed_actor["application"]["generation"], "2");
        assert_ne!(renewed_actor["application"]["session_ref"], original_actor["application"]["session_ref"]);
        let mut fixture = Self { online: s, owner, original, original_actor, renewed_actor };
        let (publication, query, signed, answer) = fixture.resolution().await;
        fixture.assert_renewed(&answer);
        let policy = az::Policy::new(publication.policy.clone().unwrap()).unwrap();
        let entitlement = &fixture.original.plan().value()["authority"]["entitlement"];
        let decision = policy.authorize(az::Input { actor: &fixture.renewed_actor, action: "execution.submit",
            resource: &entitlement["resource"], history: None,
            execution: Some(az::Execution { target: &entitlement["target"], bounds: &fixture.original.plan().value()["bounds"] }),
            time: fixture.online.time() }).expect("positive control: renewed actor still has execution authority");
        assert_eq!(decision.entitlement.as_ref(), Some(entitlement));
        let s = &mut fixture.online;
        let ack = s.b.apply_native_policy_with_resolution(s.rev(), &publication, None, s.host.peer(), &s.host_key,
            s.time(), Some((&query, &signed))).expect("positive control: genuine renewal adoption");
        s.f.c.acknowledge("host-a", &ack, s.clock()).expect("positive control: canonical owner accepts actual ack");
        fixture.assert_retained(false);
        fixture
    }
    async fn resolution(&mut self) -> (Publication, Query, Signed, Answer) {
        let s = &mut self.online;
        let publication = recovery_view(s).await;
        let policy = az::Policy::new(publication.policy.clone().unwrap()).unwrap();
        let original_time = az::Time { now_ms: 10_000, skew_ms: 0 };
        assert_eq!(policy.actor_evaluation(&self.original_actor, original_time),
            Err(az::ActorRejection::MissingPublishedCredential), "precondition: exact missing row, not unrelated actor failure");
        policy.missing_published_credential(&self.original_actor, original_time)
            .expect("precondition: absence is the only actor rejection");
        let query = s.b.retained_session_query(&publication, s.host.peer(), s.time(), s.time().now_ms + 5_000)
            .expect("fixture: protected query selection").expect("fixture: current online policy");
        assert_eq!(query.actors, vec![self.original_actor.clone()], "precondition: real original operation selected for continuity");
        let signed = s.f.c.resolve_retained_sessions(s.server.peer(), "host-a", &query, s.clock())
            .expect("fixture: canonical Authority resolution");
        let answer: Answer = signed.verify(DOMAIN, &s.f.key.public_key()).expect("fixture: real Authority signature");
        answer.verify(&query, s.host.peer().binding(), 0, s.time()).expect("fixture: current channel/query/deadline binding");
        (publication, query, signed, answer)
    }
    fn assert_renewed(&self, answer: &Answer) {
        let reference = self.original_actor["application"]["session_ref"].as_str().unwrap();
        assert_eq!(answer.outcomes.get(reference), Some(&Outcome::Renewed { issued_ms: 10_000, expires_ms: 40_000 }),
            "precondition: complete real issuance/receipt provenance yields a positive renewal fact");
    }
    fn assert_retained(&self, cancel_requested: bool) {
        let snapshot = self.online.b.store().snapshot().unwrap();
        climax_contracts::schema::validate(&self.owner,"owner").expect("retained owner schema");
        let actual = snapshot.operations().get(self.owner["operation_id"].as_str().unwrap())
            .expect("original operation must remain retained");
        assert_eq!(actual.plan().value()["owner"],self.owner,"exact retained owner binding");
        assert_eq!(actual.plan(), self.original.plan(), "original plan must stay immutable");
        assert_eq!(actual.t0(), self.original.t0(), "original T0 must stay immutable");
        assert_eq!(actual.attempts(), self.original.attempts(), "no new permit, receipt or execution attempt");
        assert!(!actual.terminal(), "cancellation intent is not a fabricated terminal result");
        assert_eq!(actual.cancel_requested(), cancel_requested);
    }
    fn apply(&mut self, publication: &Publication, query: &Query, signed: &Signed) {
        let s = &mut self.online;
        s.b.apply_native_policy_with_resolution(s.rev(), publication, None, s.host.peer(), &s.host_key,
            s.time(), Some((query, signed))).expect("negative control: genuine policy adoption commits cancellation intent");
    }
}

#[tokio::test]
async fn same_family_renewal_cancels_retained_work_after_execution_entitlement_revocation() {
    let mut fixture = RenewedWork::new().await;
    let s = &mut fixture.online;
    s.material.now.set(12_000);
    s.f.act_at(Mutation::RevokeEntitlement { entitlement: "entitlement-a".into() }, s.clock())
        .expect("negative trigger: real execution entitlement revocation");
    assert!(s.f.c.store.state.entitlements["entitlement-a"].revoked);
    assert!(s.f.c.store.state.local_admissions[ADMISSION].revocation_revision.is_none(),
        "the credential admission itself remains valid");
    let (publication, query, signed, answer) = fixture.resolution().await;
    fixture.assert_renewed(&answer);
    let policy = az::Policy::new(publication.policy.clone().unwrap()).unwrap();
    policy.actor(&fixture.renewed_actor, fixture.online.time()).expect("renewed actor remains authenticated");
    let plan = fixture.original.plan().value();
    let entitlement = &plan["authority"]["entitlement"];
    let missing = policy.missing_published_credential(&fixture.original_actor, az::Time { now_ms: 10_000, skew_ms: 0 }).unwrap();
    assert_eq!(missing.authorize_retained_execution(az::Input { actor: &fixture.original_actor,
        action: "execution.submit", resource: &entitlement["resource"], history: None,
        execution: Some(az::Execution { target: &entitlement["target"], bounds: &plan["bounds"] }),
        time: az::Time { now_ms: 10_000, skew_ms: 0 } }).unwrap_err(), "entitlement_required",
        "a positive lifecycle fact cannot replace the current execution grant");
    fixture.apply(&publication, &query, &signed);
    fixture.assert_retained(true);
}

#[tokio::test]
async fn same_family_renewal_cancels_retained_work_after_local_admission_revocation() {
    let mut fixture = RenewedWork::new().await;
    let s = &mut fixture.online;
    s.material.now.set(12_000);
    s.f.act_at(Mutation::RevokeLocalApplication { admission: ADMISSION.into() }, s.clock())
        .expect("negative trigger: real current admission revocation");
    assert!(s.f.c.store.state.local_admissions[ADMISSION].revocation_revision.is_some());
    assert!(!s.f.c.store.state.entitlements["entitlement-a"].revoked,
        "the execution entitlement itself remains unchanged");
    let (publication, query, signed, answer) = fixture.resolution().await;
    let reference = fixture.original_actor["application"]["session_ref"].as_str().unwrap();
    assert_eq!(answer.outcomes.get(reference), Some(&Outcome::Unknown),
        "same-family historical renewal cannot revive a revoked current admission");
    fixture.apply(&publication, &query, &signed);
    fixture.assert_retained(true);
}
