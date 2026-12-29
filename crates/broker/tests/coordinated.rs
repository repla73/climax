#[path = "../../host-channel/tests/support/mod.rs"]
mod transport_support;
use climax_broker::{
    broker::{Admission, Broker, request_bytes},
    coordinated::{CoordinatedAuthority, Delegations, HostEnrollment},
    plan::{
        CheckStage, Control, CurrentFacts, HostAuthority, RecoveryProof, Resolution, ResolvedPlan,
    },
    store::{DomainStore, MemoryStore},
};
use climax_contracts::{
    Result,
    canonical::{canonical, digest, hex},
    schema::Record,
};
use climax_host_channel::*;
use serde_json::{Value, json};
use std::cell::Cell;
fn f(name: &str) -> Value {
    serde_json::from_str::<Value>(include_str!(
        "../../../tests/conformance/climax/v1/corpus.json"
    ))
    .unwrap()["fixtures"][name]
        .clone()
}
struct Local {
    p: Value,
    now: Cell<i64>,
    deny: Cell<bool>,
}
impl HostAuthority for Local {
    fn authenticate_retry(&self, r: &Record, _: &[u8]) -> Result<()> {
        require(
            r.value()["principal"] == self.p["identity"]["principal"],
            "authority_denied",
        )
    }
    fn resolve(&self, _: &Record) -> Result<Resolution> {
        Ok(Resolution {
            operation_id: self.p["operation_id"].as_str().unwrap().into(),
            identity: self.p["identity"].clone(),
            authority: self.p["authority"].clone(),
            components: self.p["components"].clone(),
            material_inputs: self.p["material_inputs"].clone(),
            executable_digests: self.p["invocation"]["commands"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c["executable_digest"].as_str().unwrap().into())
                .collect(),
            locks: json!([]),
            now_ms: 200,
        })
    }
    fn current(&self, _: &ResolvedPlan, _: &Value, _: CheckStage) -> Result<CurrentFacts> {
        require(!self.deny.get(), "local_denial")?;
        Ok(CurrentFacts {
            identity: self.p["identity"].clone(),
            authority: self.p["authority"].clone(),
            components: self.p["components"].clone(),
            material_inputs: self.p["material_inputs"].clone(),
            locks: json!([]),
            now_ms: self.now.get(),
            trusted_time: true,
            ready: true,
            approval_plan_digest: None,
            delegation: None,
            max_permit_lifetime_ms: 1000,
        })
    }
    fn authorize_control(&self, _: &ResolvedPlan, _: Control) -> Result<()> {
        Ok(())
    }
    fn verify_evidence(&self, _: &ResolvedPlan, _: &Record) -> Result<()> {
        Err("owner_evidence_required")
    }
    fn compare_legacy(&self, _: &Record, _: &[u8]) -> Result<bool> {
        Ok(false)
    }
    fn verify_absence(&self, _: &ResolvedPlan, _: &RecoveryProof) -> Result<()> {
        Err("owner_evidence_required")
    }
    fn authorize_retry_actor(&self, _: &ResolvedPlan, _: &str) -> Result<()> {
        Err("authority_denied")
    }
}
fn clock(p: &Value, now: i64) -> Option<Clock> {
    Some(Clock {
        now_ms: now,
        skew_ms: p["authority"]["max_clock_skew_ms"].as_i64().unwrap(),
        max_lifetime_ms: p["authority"]["max_grant_lifetime_ms"].as_i64().unwrap(),
    })
}
fn route(p: &Value, key: &SigningKey, gate: &Delegations) -> Signed {
    let mut d = f("delegation");
    d["plan_digest"] = json!(digest("plan", p).unwrap());
    d["ceiling"] = p["bounds"].clone();
    d["evidence_ref"] = p["authority"]["delegation_ref"].clone();
    let mut r = f("coordinator-route");
    r["plan_digest"] = d["plan_digest"].clone();
    r["delegation_hex"] = json!(hex(&canonical(&d).unwrap()));
    key.sign(
        DELEGATION_DOMAIN,
        &DelegatedRoute {
            session: gate.channel_session().unwrap().0.into(),
            channel_binding: gate.channel_session().unwrap().1.into(),
            coordinator: Identity {
                id: "climax-coordinator-a".into(),
                generation: "1".into(),
            },
            broker: Identity {
                id: "climax-broker-a".into(),
                generation: "7".into(),
            },
            key_ref: "coordinator-key".into(),
            route: r,
        },
    )
    .unwrap()
}
async fn setup() -> (CoordinatedAuthority<Local>, ResolvedPlan, Value, SigningKey) {
    let mut p = f("coordinated-plan");
    p["authority"]["grant"]["issuer"] = json!("climax-coordinator-a");
    let local = Local {
        p,
        now: Cell::new(300),
        deny: Cell::new(false),
    };
    let q = f("public-request");
    let request = Record::from_value(q.clone(), "public-request").unwrap();
    let plan = ResolvedPlan::resolve(request.clone(), &local.resolve(&request).unwrap()).unwrap();
    let certs = transport_support::Certificates::new();
    let (host, _) = certs.pair().await;
    let key = SigningKey::ephemeral().unwrap();
    let enrollment = HostEnrollment {
        coordinator: Identity {
            id: "climax-coordinator-a".into(),
            generation: "1".into(),
        },
        coordinator_certificate: hash(certs.server.as_ref()),
        coordinator_key_ref: "coordinator-key".into(),
        coordinator_public_key: key.public_key(),
        host: Identity {
            id: "host-a".into(),
            generation: "3".into(),
        },
        broker: Identity {
            id: "climax-broker-a".into(),
            generation: "7".into(),
        },
        membership_epoch: "2".into(),
        principal: f("identity")["principal"].clone(),
        local_ceiling: f("bounds"),
    };
    let hello = Hello {
        versions: vec![VERSION],
        capabilities: CAPABILITIES.iter().map(|c| c.to_string()).collect(),
        coordinator: enrollment.coordinator.clone(),
        host: enrollment.host.clone(),
        broker: enrollment.broker.clone(),
        membership_epoch: "2".into(),
        key_ref: "host-key".into(),
        nonce: "session".into(),
        channel_binding: host.peer().binding().into(),
        evidence_cursor: 0,
        outstanding: vec![],
    };
    let welcome = Welcome {
        version: VERSION,
        capabilities: hello.capabilities.clone(),
        session: "session".into(),
        cursor: 0,
        outstanding: vec![],
    };
    let mut delegations = Delegations::new(enrollment).unwrap();
    delegations.bind(host.peer(), &hello, &welcome).unwrap();
    (CoordinatedAuthority { local, delegations }, plan, q, key)
}
#[tokio::test]
async fn signed_delegation_feeds_unchanged_host_t0_and_replay_ownership() {
    let (mut authority, plan, q, key) = setup().await;
    let signed = route(plan.value(), &key, &authority.delegations);
    authority
        .delegations
        .accept(
            "session",
            signed.clone(),
            plan.value(),
            clock(plan.value(), 300),
        )
        .unwrap();
    assert_eq!(
        authority
            .delegations
            .accept("session", signed, plan.value(), clock(plan.value(), 300)),
        Err("replay")
    );
    let store = MemoryStore::new(
        Record::from_value(plan.value()["components"]["broker"].clone(), "component").unwrap(),
        vec![],
        true,
    )
    .unwrap();
    let mut broker = Broker::new(store);
    let retry = Record::from_value(q["retry"].clone(), "retry_identity").unwrap();
    let admission = broker
        .admit(0, &retry, &request_bytes(&q).unwrap(), &authority)
        .unwrap();
    assert!(matches!(admission, Admission::Reserved { .. }));
    let rev = broker.store().snapshot().unwrap().revision();
    assert!(matches!(
        broker
            .admit(rev, &retry, &request_bytes(&q).unwrap(), &authority)
            .unwrap(),
        Admission::Existing { .. }
    ));
    authority.local.deny.set(true);
    assert!(
        authority
            .current(&plan, &json!([]), CheckStage::Start)
            .is_err()
    );
    authority.local.deny.set(false);
    authority
        .delegations
        .control(
            "session",
            &ControlRequest {
                child: "operation-a".into(),
                request_id: "revoke".into(),
                kind: ControlKind::Revoke,
            },
        )
        .unwrap();
    assert_eq!(
        authority
            .current(&plan, &json!([]), CheckStage::Start)
            .err(),
        Some("revoked")
    );
}
#[tokio::test]
async fn signature_exact_issuer_principal_host_generation_plan_and_profile_tampering_denied() {
    let (mut a, p, _, key) = setup().await;
    let signed = route(p.value(), &key, &a.delegations);
    let wrong = SigningKey::ephemeral().unwrap();
    assert!(
        a.delegations
            .accept(
                "session",
                route(p.value(), &wrong, &a.delegations),
                p.value(),
                clock(p.value(), 300)
            )
            .is_err()
    );
    for field in [
        "issuer",
        "audience",
        "host_ref",
        "host_generation",
        "membership_epoch",
        "plan_digest",
        "child_operation",
    ] {
        let mut r: DelegatedRoute = signed.verify(DELEGATION_DOMAIN, &key.public_key()).unwrap();
        let raw = climax_contracts::canonical::unhex(r.route["delegation_hex"].as_str().unwrap())
            .unwrap();
        let mut d = climax_contracts::canonical::committed(&raw).unwrap();
        d[field] = json!(if field == "plan_digest" {
            "0".repeat(64)
        } else {
            "wrong".into()
        });
        r.route["delegation_hex"] = json!(hex(&canonical(&d).unwrap()));
        assert!(
            a.delegations
                .accept(
                    "session",
                    key.sign(DELEGATION_DOMAIN, &r).unwrap(),
                    p.value(),
                    clock(p.value(), 300)
                )
                .is_err(),
            "{field}"
        );
    }
    let mut p = p.value().clone();
    p["bounds"]["profile_digest"] = json!("0".repeat(64));
    assert!(
        a.delegations
            .accept(
                "session",
                route(&p, &key, &a.delegations),
                &p,
                clock(&p, 300)
            )
            .is_err()
    );
}
#[tokio::test]
async fn local_ceiling_intersection_rejects_more_effects_limits_and_weaker_proofs() {
    let (mut a, p, _, key) = setup().await;
    for field in [
        "limits",
        "effects",
        "filesystem",
        "run_as",
        "required_evidence",
    ] {
        let mut changed = p.value().clone();
        match field {
            "limits" => changed["bounds"]["limits"]["pids"] = json!(999),
            "effects" => changed["bounds"]["effects"] = json!(["observe", "host_mutate"]),
            "filesystem" => {
                changed["bounds"]["filesystem"] = json!(["workspace-root-a", "host-root"])
            }
            "run_as" => changed["bounds"]["run_as"] = json!("root"),
            _ => changed["bounds"]["required_evidence"] = json!(["process_exit"]),
        }
        // Each signed coordinator envelope is validly signed; only host-local
        // ceiling/semantic checks distinguish this from an authorized request.
        assert!(
            a.delegations
                .accept(
                    "session",
                    route(&changed, &key, &a.delegations),
                    &changed,
                    clock(&changed, 300)
                )
                .is_err(),
            "{field}"
        );
    }
}
#[tokio::test]
async fn partition_allows_only_preissued_bounded_grant_and_expiry_revocation_deny() {
    let (mut a, p, _, key) = setup().await;
    let signed = route(p.value(), &key, &a.delegations);
    assert!(
        a.delegations
            .accept("session", signed.clone(), p.value(), None)
            .is_err()
    );
    assert!(
        a.delegations
            .accept("session", signed.clone(), p.value(), clock(p.value(), 8000))
            .is_err()
    );
    a.delegations
        .accept("session", signed.clone(), p.value(), clock(p.value(), 300))
        .unwrap();
    a.delegations.disconnect();
    assert!(
        a.delegations
            .current(p.value(), clock(p.value(), 400))
            .is_ok()
    );
    assert!(
        a.delegations
            .current(p.value(), clock(p.value(), 300))
            .is_err()
    );
    assert!(
        a.delegations
            .current(p.value(), clock(p.value(), 8000))
            .is_err()
    );
    assert!(
        a.delegations
            .accept("session", signed, p.value(), clock(p.value(), 400))
            .is_err()
    );
}
#[test]
fn single_host_direct_admission_requires_no_coordinator() {
    let local = Local {
        p: f("plan"),
        now: Cell::new(300),
        deny: Cell::new(false),
    };
    let q = f("public-request");
    let store = MemoryStore::new(
        Record::from_value(local.p["components"]["broker"].clone(), "component").unwrap(),
        vec![],
        true,
    )
    .unwrap();
    let mut b = Broker::new(store);
    let r = Record::from_value(q["retry"].clone(), "retry_identity").unwrap();
    assert!(matches!(
        b.admit(0, &r, &request_bytes(&q).unwrap(), &local).unwrap(),
        Admission::Reserved { .. }
    ));
}
