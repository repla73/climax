use climax_broker::{
    broker::{Admission, Broker, IssuedPermit, request_bytes},
    decisions,
    fake::{Consumption, FakeConsumer},
    plan::{
        CheckStage, Control, CurrentFacts, HostAuthority, RecoveryProof, Resolution, ResolvedPlan,
    },
    store::DomainStore,
};
use climax_contracts::{
    Result,
    canonical::{canonical, digest},
    schema::Record,
};
use serde_json::{Value, json};
use std::{
    cell::Cell,
    sync::{Arc, Mutex},
};
fn record(v: Value, def: &str) -> Record {
    Record::from_value(v, def).unwrap()
}
fn fixture(name: &str) -> Value {
    support::fixture(name)
}
struct Host {
    p: Value,
    locks: Value,
    now: Cell<i64>,
    deny: Option<&'static str>,
    approved: Option<String>,
    delegation_expires: Option<i64>,
}
impl Host {
    fn new() -> Self {
        Self {
            p: fixture("plan"),
            locks: json!([]),
            now: Cell::new(300),
            deny: None,
            approved: None,
            delegation_expires: None,
        }
    }
    fn check(&self, key: &str) -> Result<()> {
        if self.deny == Some(key) {
            Err("authority_denied")
        } else {
            Ok(())
        }
    }
}
impl HostAuthority for Host {
    fn authenticate_retry(&self, retry: &Record, _: &[u8]) -> Result<()> {
        self.check("authentication")?;
        if retry.value()["principal"] != self.p["identity"]["principal"] {
            Err("authority_denied")
        } else {
            Ok(())
        }
    }
    fn resolve(&self, _: &Record) -> Result<Resolution> {
        self.check("resolution")?;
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
            locks: self.locks.clone(),
            now_ms: 200,
        })
    }
    fn current(&self, plan: &ResolvedPlan, _: &Value, _: CheckStage) -> Result<CurrentFacts> {
        self.check("current")?;
        Ok(CurrentFacts {
            identity: self.p["identity"].clone(),
            authority: self.p["authority"].clone(),
            components: self.p["components"].clone(),
            material_inputs: self.p["material_inputs"].clone(),
            locks: self.locks.clone(),
            now_ms: self.now.get(),
            trusted_time: self.deny != Some("time"),
            ready: self.deny != Some("ready"),
            approval_plan_digest: self.approved.clone(),
            delegation: self.delegation_expires.map(|expires| {
                let mut delegation = fixture("delegation");
                delegation["issuer"] = self.p["authority"]["membership_authority"].clone();
                delegation["audience"] = plan.value()["identity"]["broker"]["ref"].clone();
                delegation["principal"] = plan.value()["identity"]["principal"].clone();
                delegation["host_ref"] = plan.value()["identity"]["host_ref"].clone();
                delegation["host_generation"] = plan.value()["identity"]["host_generation"].clone();
                delegation["membership_epoch"] =
                    plan.value()["identity"]["membership_generation"].clone();
                delegation["plan_digest"] = json!(plan.digest());
                delegation["ceiling"] = plan.value()["bounds"].clone();
                delegation["child_operation"] = plan.value()["operation_id"].clone();
                delegation["evidence_ref"] = self.p["authority"]["delegation_ref"].clone();
                delegation["not_before_ms"] = json!(100);
                delegation["expires_ms"] = json!(expires);
                record(delegation, "delegation")
            }),
            max_permit_lifetime_ms: 6000,
        })
    }
    fn authorize_control(&self, _: &ResolvedPlan, _: Control) -> Result<()> {
        self.check("control")
    }
    fn verify_evidence(&self, _: &ResolvedPlan, _: &Record) -> Result<()> {
        self.check("evidence")
    }
    fn compare_legacy(&self, _: &Record, original: &[u8]) -> Result<bool> {
        self.check("legacy")?;
        Ok(original == b"authenticated original legacy bytes")
    }
    fn verify_absence(&self, _: &ResolvedPlan, _: &RecoveryProof) -> Result<()> {
        self.check("absence")
    }
    fn authorize_retry_actor(&self, _: &ResolvedPlan, actor: &str) -> Result<()> {
        self.check("actor")?;
        if actor == "recovery-a" {
            Ok(())
        } else {
            Err("authority_denied")
        }
    }
}
fn broker(h: &Host) -> Broker<MemoryStore> {
    Broker::new(
        MemoryStore::new(
            record(h.p["components"]["broker"].clone(), "component"),
            vec![],
            true,
        )
        .unwrap(),
    )
}
fn revision(b: &Broker<MemoryStore>) -> u64 {
    b.store().snapshot().unwrap().revision()
}
fn admit(b: &mut Broker<MemoryStore>, h: &Host, q: &Value) -> Result<Admission> {
    b.admit(
        revision(b),
        &record(q["retry"].clone(), "retry_identity"),
        &request_bytes(q)?,
        h,
    )
}
fn owner(b: &Broker<MemoryStore>) -> Value {
    b.store()
        .snapshot()
        .unwrap()
        .operations()
        .values()
        .next()
        .unwrap()
        .plan()
        .value()["owner"]
        .clone()
}
fn issue(b: &mut Broker<MemoryStore>, h: &Host, o: &Value) -> Result<IssuedPermit> {
    b.issue(revision(b), o, "attempt-a", "nonce-a", 4000, None, h)
}
fn consume(
    b: &mut Broker<MemoryStore>,
    h: &Host,
    e: &mut FakeConsumer,
    p: &IssuedPermit,
    o: &Value,
) -> Result<Record> {
    h.now.set(320);
    let c = match e.consume(p, h)? {
        Consumption::First(c) | Consumption::Existing(c) => c,
    };
    b.observe_consumption(revision(b), o, c.clone(), h)?;
    Ok(c)
}
fn physical_receipt(p: &IssuedPermit, c: &Record, facts: Value, seq: i64) -> Record {
    let p = p.record().value();
    record(
        json!({
"schema":"climax.receipt/1",
"writer_role":"supervisor",
"writer":p["endpoint"],
"owner":p["owner"],
"attempt_id":p["attempt_id"],
"plan_digest":p["plan_digest"],
"invocation_digest":p["invocation_digest"],
"consumption_digest":digest("consumption",
c.value()).unwrap(),
"sequence":seq,
"facts":facts,
"stdout":{
"retained_bytes":0,
"digest":"0".repeat(64)},
"stderr":{
"retained_bytes":0,
"digest":"0".repeat(64)}}),
        "receipt",
    )
}
fn started() -> Value {
    json!({
"start":"started",
"exit":"zero",
"output":"proven",
"truncated":false,
"cleanup":"proven",
"residue":"none",
"publication":"not_applicable",
"semantic":"not_required",
"cancel":"none",
"absence_proof":null,
"transfer_receipt":null})
}
fn prestart(cancel: bool) -> Value {
    json!({
"start":"not_started",
"exit":"not_applicable",
"output":"proven",
"truncated":false,
"cleanup":"proven",
"residue":"none",
"publication":"not_applicable",
"semantic":"not_required",
"cancel":if cancel {
"confirmed"} else {
"none"},
"absence_proof":"2".repeat(64),
"transfer_receipt":null})
}
#[test]
fn immutable_resolution_exact_bytes_and_approval() {
    let mut h = Host::new();
    let q = fixture("public-request");
    let input = record(q.clone(), "public-request");
    let r = h.resolve(&input).unwrap();
    let p = ResolvedPlan::resolve(input.clone(), &r).unwrap();
    assert_eq!(p.value(), &fixture("plan"));
    assert_eq!(
        p.record().original_bytes(),
        canonical(&fixture("plan")).unwrap()
    );
    assert_eq!(p.digest(), digest("plan", &fixture("plan")).unwrap());
    let mut q_null = q.clone();
    q_null["invocation"]["commands"][0]["executable_digest"] = Value::Null;
    let p_null = ResolvedPlan::resolve(record(q_null.clone(), "public-request"), &r).unwrap();
    assert_eq!(p_null.value()["invocation"], p.value()["invocation"]);
    assert_ne!(
        p_null.value()["request_fingerprint"],
        p.value()["request_fingerprint"]
    );
    assert_eq!(p_null.request().value(), &q_null);
    let mut widened = q.clone();
    widened["bounds"]["limits"]["cpu_ms"] = json!(2000);
    let narrowed = ResolvedPlan::resolve(record(widened, "public-request"), &r).unwrap();
    assert_eq!(narrowed.value()["bounds"]["limits"]["cpu_ms"], 1000);
    assert_ne!(narrowed.digest(), p.digest());
    h.p["authority"]["approval"] = json!("exact_plan");
    h.p["authority"]["approval_evidence_ref"] = json!("approval-a");
    let mut b = broker(&h);
    assert_eq!(admit(&mut b, &h, &q), Err("authority_denied"));
    let approved = ResolvedPlan::resolve(
        input,
        &h.resolve(&record(q.clone(), "public-request")).unwrap(),
    )
    .unwrap();
    h.approved = Some(approved.digest());
    assert!(admit(&mut b, &h, &q).is_ok());
    h.approved = Some("0".repeat(64));
    let o = owner(&b);
    assert!(issue(&mut b, &h, &o).is_err());
}
#[test]
fn admission_and_t1_recheck_every_identity_policy_artifact_and_lock() {
    for path in [
        "/principal_generation",
        "/membership_generation",
        "/host_generation",
        "/workspace/generation",
        "/workspace/root_identity",
        "/run_as/generation",
        "/profile/generation",
        "/profile/policy_digest",
        "/broker/generation",
        "/policy_epoch",
    ] {
        let mut h = Host::new();
        let mut b = broker(&h);
        let q = fixture("public-request");
        admit(&mut b, &h, &q).unwrap();
        let o = owner(&b);
        let old = b.store().snapshot().unwrap();
        *h.p["identity"].pointer_mut(path).unwrap() = json!(if path.contains("digest")
            || path.contains("root_identity")
        {
            "0".repeat(64)
        } else {
            "99999999999999999999".into()
        });
        assert!(issue(&mut b, &h, &o).is_err(), "{path}");
        assert_eq!(b.store().snapshot().unwrap(), old);
        // Original matching retry still reaches its owner under new runtime facts.
        assert!(
            matches!(admit(&mut b, &h, &q), Ok(Admission::Existing { .. })),
            "{path}"
        );
    }
    for flag in ["authentication", "current", "time", "ready"] {
        let mut h = Host::new();
        let mut b = broker(&h);
        h.deny = Some(flag);
        assert!(admit(&mut b, &h, &fixture("public-request")).is_err());
        assert!(b.store().snapshot().unwrap().claims().is_empty());
    }
    for path in [
        "/authority/grant/expires_ms",
        "/components/supervisor/generation",
        "/material_inputs",
    ] {
        let mut h = Host::new();
        let mut b = broker(&h);
        admit(&mut b, &h, &fixture("public-request")).unwrap();
        let o = owner(&b);
        *h.p.pointer_mut(path).unwrap() = match path {
            "/material_inputs" => json!([{"ref":"input-a","digest":"0".repeat(64)}]),
            "/authority/grant/expires_ms" => json!(299),
            _ => json!("2"),
        };
        assert!(issue(&mut b, &h, &o).is_err());
    }
}
#[test]
fn physical_owner_serializes_empty_lock_requests_and_preserves_the_original() {
    let mut h = Host::new();
    let mut b = broker(&h);
    let q = fixture("public-request");
    let first = admit(&mut b, &h, &q).unwrap();
    let Admission::Reserved { owner: original, .. } = first else { panic!("expected T0") };
    h.p["operation_id"] = json!("new-operation");
    let mut next = q.clone();
    next["retry"]["key"] = json!("new-key");
    let retained = b.store().snapshot().unwrap();
    assert_eq!(admit(&mut b, &h, &next), Err("physical_owner_busy"));
    assert_eq!(b.store().snapshot().unwrap(), retained);
    assert!(matches!(admit(&mut b, &h, &q), Ok(Admission::Existing { .. })));
    b.prestart(revision(&b), &original, "preparation_failed", &"0".repeat(64), prestart(false), &h).unwrap();
    assert!(matches!(admit(&mut b, &h, &next), Ok(Admission::Reserved { .. })));
}

#[test]
fn atomic_claims_locks_and_failed_commits() {
    let mut h = Host::new();
    h.locks = json!([{"resource":"workspace-root-a","generation":"1","fence":"1"}]);
    let mut store = MemoryStore::new(
        record(h.p["components"]["broker"].clone(), "component"),
        vec![],
        true,
    )
    .unwrap();
    store.fail_next_commit();
    let mut b = Broker::new(store);
    let q = fixture("public-request");
    let old = b.store().snapshot().unwrap();
    assert_eq!(admit(&mut b, &h, &q), Err("quarantined"));
    assert_eq!(b.store().snapshot().unwrap(), old);
    admit(&mut b, &h, &q).unwrap();
    let o = owner(&b);
    let mut q2 = q.clone();
    q2["retry"]["key"] = json!("other-key");
    h.p["operation_id"] = json!("other-operation");
    let old = b.store().snapshot().unwrap();
    assert_eq!(admit(&mut b, &h, &q2), Err("physical_owner_busy"));
    assert_eq!(b.store().snapshot().unwrap(), old);
    h.p["operation_id"] = json!("operation-a");
    let mut store = b.into_store();
    store.fail_next_commit();
    let mut b = Broker::new(store);
    assert!(issue(&mut b, &h, &o).is_err());
    assert_eq!(b.store().snapshot().unwrap(), old);
    issue(&mut b, &h, &o).unwrap();
    assert_eq!(b.status(&o, &h).unwrap().attempts().len(), 1);
}
#[test]
fn two_contenders_have_one_atomic_t0() {
    let h = Host::new();
    let b = Arc::new(Mutex::new(broker(&h)));
    let joins: Vec<_> = (0..2)
        .map(|_| {
            let b = b.clone();
            std::thread::spawn(move || {
                let h = Host::new();
                let q = fixture("public-request");
                let mut b = b.lock().unwrap();
                b.admit(
                    0,
                    &record(q["retry"].clone(), "retry_identity"),
                    &request_bytes(&q).unwrap(),
                    &h,
                )
            })
        })
        .collect();
    let results: Vec<_> = joins.into_iter().map(|j| j.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    let b = b.lock().unwrap();
    let s = b.store().snapshot().unwrap();
    assert_eq!(s.claims().len(), 1);
    assert_eq!(s.operations().len(), 1);
}
#[test]
fn original_public_retry_claim_survives_changes_and_foreign_tombstones() {
    let h = Host::new();
    let q = fixture("public-request");
    let mut b = broker(&h);
    admit(&mut b, &h, &q).unwrap();
    let mut changed = q.clone();
    changed["target_identity"]["host_generation"] = json!("33");
    assert_eq!(admit(&mut b, &h, &changed), Err("retry_conflict"));
    let mut retry = q["retry"].clone();
    retry["request_contract"] = json!("climax.public-request/2");
    assert_eq!(
        b.admit(
            revision(&b),
            &record(retry, "retry_identity"),
            b"unknown new decoder",
            &h
        ),
        Err("retry_conflict")
    );
    let local = b
        .store()
        .snapshot()
        .unwrap()
        .claims()
        .values()
        .next()
        .unwrap()
        .value()
        .clone();
    for terminal in [false, true] {
        for generation in ["1", "99999999999999999999"] {
            let mut foreign = local.clone();
            foreign["kind"] = json!("foreign_tombstone");
            foreign["owner"]["store_uuid"] = json!("legacy-store");
            foreign["owner"]["store_generation"] = json!(generation);
            foreign["source"] = json!({
"repository":"example/demo-app",
"commit":"0".repeat(40),
"path":"historical-source",
"blob_digest":"0".repeat(64),
"store_uuid":"legacy-store",
"store_generation":generation,
"schema_version":"legacy/1",
"owner_claim_high_water":1,
"operation_high_water":1,
"export_digest":"0".repeat(64)});
            if terminal {
                foreign["terminal_projection"] =
                    json!({"ref":"terminal-a","digest":"0".repeat(64)});
            }
            let store = MemoryStore::new(
                record(h.p["components"]["broker"].clone(), "component"),
                vec![record(foreign.clone(), "retry-claim")],
                true,
            )
            .unwrap();
            let mut b = Broker::new(store);
            assert!(matches!(
                admit(&mut b, &h, &q),
                Ok(Admission::Existing { .. })
            ));
            assert!(b.store().snapshot().unwrap().operations().is_empty());
            assert!(
                b.issue(revision(&b), &foreign["owner"], "a", "n", 4000, None, &h)
                    .is_err()
            );
        }
    }
    let store = MemoryStore::new(
        record(h.p["components"]["broker"].clone(), "component"),
        vec![],
        false,
    )
    .unwrap();
    assert_eq!(admit(&mut Broker::new(store), &h, &q), Err("quarantined"));
}
#[test]
fn one_use_possible_dispatch_cancellation_and_monotonic_receipts() {
    let mut h = Host::new();
    let mut b = broker(&h);
    admit(&mut b, &h, &fixture("public-request")).unwrap();
    let o = owner(&b);
    let p = issue(&mut b, &h, &o).unwrap();
    assert_eq!(b.status(&o, &h).unwrap().outcome(), "outcome_unknown");
    assert!(
        b.prestart(
            revision(&b),
            &o,
            "preparation_failed",
            &"0".repeat(64),
            prestart(false),
            &h
        )
        .is_err()
    );
    assert!(issue(&mut b, &h, &o).is_err());
    let mut e =
        FakeConsumer::new(record(h.p["components"]["supervisor"].clone(), "component")).unwrap();
    let c = consume(&mut b, &h, &mut e, &p, &o).unwrap();
    h.now.set(99999);
    assert!(matches!(e.consume(&p, &h), Ok(Consumption::Existing(_))));
    h.now.set(320);
    h.deny = Some("control");
    assert!(b.status(&o, &h).is_err());
    assert!(e.consume(&p, &h).is_err());
    h.deny = None;
    let mut unknown = started();
    unknown["start"] = json!("possible_start");
    unknown["exit"] = json!("nonzero");
    let receipt = physical_receipt(&p, &c, unknown, 2);
    assert_eq!(
        b.settle(revision(&b), &o, receipt, &h).unwrap().value()["outcome"],
        "outcome_unknown"
    );
    // Known exit cannot be rewritten into a success later.
    assert!(
        b.settle(revision(&b), &o, physical_receipt(&p, &c, started(), 3), &h)
            .is_err()
    );
    let mut known = started();
    known["exit"] = json!("nonzero");
    let receipt = physical_receipt(&p, &c, known, 3);
    let t2 = b.settle(revision(&b), &o, receipt.clone(), &h).unwrap();
    assert_eq!(t2.value()["outcome"], "failure");
    assert_eq!(b.settle(revision(&b), &o, receipt, &h).unwrap(), t2);
    assert!(matches!(
        admit(&mut b, &h, &fixture("public-request")),
        Ok(Admission::Existing { .. })
    ));
}
#[test]
fn broker_prestart_evidence_has_no_physical_attempt_and_unknown_can_reconcile() {
    for cancel in [false, true] {
        let h = Host::new();
        let mut b = broker(&h);
        admit(&mut b, &h, &fixture("public-request")).unwrap();
        let o = owner(&b);
        if cancel {
            b.cancel(revision(&b), &o, &h).unwrap();
        }
        let disposition = if cancel {
            "cancelled_before_start"
        } else {
            "preparation_failed"
        };
        let mut f = prestart(cancel);
        f["cleanup"] = json!("unknown");
        let t2 = b
            .prestart(revision(&b), &o, disposition, &"0".repeat(64), f, &h)
            .unwrap();
        assert_eq!(t2.value()["outcome"], "outcome_unknown");
        assert!(issue(&mut b, &h, &o).is_err());
        let t2 = b
            .prestart(
                revision(&b),
                &o,
                disposition,
                &"1".repeat(64),
                prestart(cancel),
                &h,
            )
            .unwrap();
        assert_eq!(
            t2.value()["outcome"],
            if cancel {
                "cancelled_not_started"
            } else {
                "failure"
            }
        );
        assert!(t2.value()["attempt_id"].is_null());
        assert!(t2.value()["receipt_digest"].is_null());
        assert!(b.status(&o, &h).unwrap().attempts().is_empty());
        assert!(b.status(&o, &h).unwrap().terminal());
    }
}
#[test]
fn logical_capacity_no_t1_settlement_keeps_revision_attempt_and_cancel_guards() {
    for race in ["none","issued","cancelled","stale"] {
        let h=Host::new();let mut b=broker(&h);
        admit(&mut b,&h,&fixture("public-request")).unwrap();let o=owner(&b);
        let before=revision(&b);
        if race=="issued" {issue(&mut b,&h,&o).unwrap();}
        if race=="cancelled" || race=="stale" {b.cancel(revision(&b),&o,&h).unwrap();}
        let expected=if race=="stale" {before}else{revision(&b)};
        let current=revision(&b);
        let result=b.prestart(expected,&o,"preparation_failed",&"0".repeat(64),prestart(false),&h);
        if race=="none" {
            let result=result.unwrap();assert_eq!(result.value()["outcome"],"failure");
            assert_eq!(result.value()["facts"]["cancel"],"none");
            assert!(b.status(&o,&h).unwrap().attempts().is_empty());
            assert!(b.status(&o,&h).unwrap().terminal());assert!(issue(&mut b,&h,&o).is_err());
        } else {
            assert!(result.is_err(),"{race}");assert_eq!(revision(&b),current);
            assert!(!b.status(&o,&h).unwrap().terminal());
            assert_eq!(b.status(&o,&h).unwrap().attempts().len(),if race=="issued" {1}else{0});
        }
    }
}
#[test]
fn recovery_needs_positive_absence_fresh_authority_same_owner_and_actor() {
    let mut h = Host::new();
    let mut q = fixture("public-request");
    let recovery = json!({
"classification":"query_before_retry",
"native_key":null,
"query_contract":"3".repeat(64),
"complete_predicate":"4".repeat(64),
"absent_predicate":"5".repeat(64)});
    q["bounds"]["recovery"] = recovery.clone();
    h.p["bounds"]["recovery"] = recovery.clone();
    for path in [
        "/authority/grant/ceiling/recovery",
        "/authority/local_ceiling/recovery",
        "/authority/workspace_ceiling/recovery",
        "/authority/run_as_ceiling/recovery",
    ] {
        *h.p.pointer_mut(path).unwrap() = recovery.clone();
    }
    let mut b = broker(&h);
    admit(&mut b, &h, &q).unwrap();
    let o = owner(&b);
    issue(&mut b, &h, &o).unwrap();
    let op = b.status(&o, &h).unwrap();
    let proof = RecoveryProof {
        owner: o.clone(),
        plan_digest: op.plan().digest(),
        attempt_id: "attempt-a".into(),
        actor: "recovery-a".into(),
        proof_ref: "verified-absence-a".into(),
        query_contract: json!("3".repeat(64)),
        absent_predicate: json!("5".repeat(64)),
    };
    h.now.set(4100);
    h.deny = Some("absence");
    assert!(
        b.authorize_retry(revision(&b), &o, proof.clone(), &h)
            .is_err()
    );
    h.deny = None;
    let mut foreign = proof.clone();
    foreign.owner["broker_generation"] = json!("9");
    assert_eq!(
        b.authorize_retry(revision(&b), &o, foreign, &h),
        Err("foreign_owner")
    );
    b.authorize_retry(revision(&b), &o, proof, &h).unwrap();
    assert!(
        b.issue(
            revision(&b),
            &o,
            "attempt-b",
            "nonce-b",
            7000,
            Some("impostor"),
            &h
        )
        .is_err()
    );
    let p = b
        .issue(
            revision(&b),
            &o,
            "attempt-b",
            "nonce-b",
            7000,
            Some("recovery-a"),
            &h,
        )
        .unwrap();
    assert_eq!(p.record().value()["owner"], o);
    let op = b.status(&o, &h).unwrap();
    assert_eq!(op.attempts().len(), 2);
    assert!(op.attempts()[0].recovery().is_some());
    assert!(op.possible_start());
    assert!(
        b.prestart(
            revision(&b),
            &o,
            "preparation_failed",
            &"0".repeat(64),
            prestart(false),
            &h
        )
        .is_err()
    );
}
#[test]
fn intersection_properties_do_not_widen_or_guess_profiles() {
    let base = fixture("plan")["bounds"].clone();
    let mut seed = 0x504f_314d_3033_u64;
    for _ in 0..512 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let mut a = base.clone();
        let mut b = base.clone();
        a["limits"]["cpu_ms"] = json!(1 + seed % 10000);
        b["limits"]["cpu_ms"] = json!(1 + (seed >> 16) % 10000);
        if seed & 1 == 0 {
            a["network"] = json!(["a", "b"]);
        } else {
            a["network"] = json!(["b", "c"]);
        }
        b["network"] = json!(["b", "d"]);
        let ab = decisions::intersect(&a, std::slice::from_ref(&b)).unwrap();
        let ba = decisions::intersect(&b, std::slice::from_ref(&a)).unwrap();
        assert_eq!(ab, ba);
        decisions::within(&ab, &a).unwrap();
        decisions::within(&ab, &b).unwrap();
        assert_eq!(
            decisions::intersect(&ab, std::slice::from_ref(&ab)).unwrap(),
            ab
        );
        assert_eq!(ab["network"], json!(["b"]));
        b["profile_digest"] = json!("0".repeat(64));
        assert!(decisions::intersect(&a, &[b]).is_err());
    }
}
#[test]
fn seeded_lifecycle_traces_match_independent_state_model() {
    // Independent small reference automaton: permit issuance permanently excludes
    // prestart, consumption is one-use, cancellation intent cannot rewrite exit,
    // and neither terminalization nor replay ever removes the owner claim.
    let mut seed = 0x4d30_335f_5450_u64;
    let mut commands = 0;
    for _ in 0..96 {
        let h = Host::new();
        let mut b = broker(&h);
        let q = fixture("public-request");
        let mut e = FakeConsumer::new(record(h.p["components"]["supervisor"].clone(), "component"))
            .unwrap();
        let (mut admitted, mut issued, mut consumed, mut cancelled) = (false, false, false, false);
        let mut terminal = None;
        let mut token = None;
        let mut c = None;
        for _ in 0..32 {
            seed = seed
                .wrapping_mul(2862933555777941757)
                .wrapping_add(3037000493);
            let action = (seed >> 32) % 7;
            commands += 1;
            let o = if admitted {
                owner(&b)
            } else {
                fixture("plan")["owner"].clone()
            };
            let old = b.store().snapshot().unwrap();
            let expected = match action {
                0 => true,
                1 => admitted && !issued && !cancelled && terminal.is_none(),
                2 => issued,
                3 => admitted,
                4 => admitted && !issued && !cancelled && terminal.is_none(),
                5 => consumed && (terminal.is_none() || terminal == Some("success")),
                6 => admitted && !issued && cancelled && terminal.is_none(),
                _ => unreachable!(),
            };
            let actual = match action {
                0 => admit(&mut b, &h, &q).map(|_| ()),
                1 => issue(&mut b, &h, &o).map(|p| {
                    token = Some(p);
                }),
                2 => {
                    if let Some(p) = &token {
                        consume(&mut b, &h, &mut e, p, &o).map(|r| {
                            c = Some(r);
                        })
                    } else {
                        Err("invalid_transition")
                    }
                }
                3 => b.cancel(revision(&b), &o, &h),
                4 | 6 => b
                    .prestart(
                        revision(&b),
                        &o,
                        if action == 4 {
                            "preparation_failed"
                        } else {
                            "cancelled_before_start"
                        },
                        &"0".repeat(64),
                        prestart(action == 6),
                        &h,
                    )
                    .map(|_| ()),
                5 => {
                    if let (Some(p), Some(c)) = (&token, &c) {
                        b.settle(revision(&b), &o, physical_receipt(p, c, started(), 2), &h)
                            .map(|_| ())
                    } else {
                        Err("invalid_transition")
                    }
                }
                _ => unreachable!(),
            };
            assert_eq!(
                actual.is_ok(),
                expected,
                "action={action} admitted={admitted} issued={issued} consumed={consumed} cancelled={cancelled} terminal={terminal:?}: {actual:?}"
            );
            if expected {
                match action {
                    0 => admitted = true,
                    1 => issued = true,
                    2 => consumed = true,
                    3 => {
                        if terminal.is_none() {
                            cancelled = true
                        }
                    }
                    4 => terminal = Some("failure"),
                    5 => terminal = Some("success"),
                    6 => terminal = Some("cancelled_not_started"),
                    _ => {}
                }
            }
            let state = b.store().snapshot().unwrap();
            state.validate().unwrap();
            if actual.is_err() {
                assert_eq!(state, old);
            }
            assert_eq!(state.claims().len(), usize::from(admitted));
            assert_eq!(state.operations().len(), usize::from(admitted));
            if admitted {
                let op = b.status(&o, &h).unwrap();
                assert_eq!(op.possible_start(), issued);
                assert_eq!(op.terminal(), terminal.is_some());
                assert_eq!(
                    op.attempts()
                        .iter()
                        .filter(|a| a.consumption().is_some())
                        .count(),
                    usize::from(consumed)
                );
                if let Some(t) = terminal {
                    assert_eq!(op.outcome(), t);
                }
            }
        }
    }
    assert_eq!(commands, 3072);
    println!("PASS: 3,072 seeded state-machine commands against an independent automaton");
}

#[test]
fn transaction_interface_rejects_restoring_a_preclaim_or_prepermit_snapshot() {
    let h = Host::new();
    let mut b = broker(&h);
    let preclaim = b.store().snapshot().unwrap();
    admit(&mut b, &h, &fixture("public-request")).unwrap();
    let o = owner(&b);
    let prepermit = b.store().snapshot().unwrap();
    issue(&mut b, &h, &o).unwrap();
    let current = b.store().snapshot().unwrap();
    let mut store = b.into_store();
    for old in [preclaim, prepermit] {
        assert!(
            store
                .transaction(current.revision(), |s| {
                    *s = old;
                    Ok(())
                })
                .is_err()
        );
        assert_eq!(store.snapshot().unwrap(), current);
    }
}

#[test]
fn cancellation_after_dispatch_waits_for_correlated_physical_truth() {
    let h = Host::new();
    let mut b = broker(&h);
    admit(&mut b, &h, &fixture("public-request")).unwrap();
    let o = owner(&b);
    let p = issue(&mut b, &h, &o).unwrap();
    b.cancel(revision(&b), &o, &h).unwrap();
    let op = b.status(&o, &h).unwrap();
    assert!(op.cancel_requested());
    assert!(op.settlement().is_none());
    assert!(op.possible_start());
    let mut endpoint =
        FakeConsumer::new(record(h.p["components"]["supervisor"].clone(), "component")).unwrap();
    let c = consume(&mut b, &h, &mut endpoint, &p, &o).unwrap();
    let mut pending = started();
    pending["cancel"] = json!("requested");
    pending["exit"] = json!("unknown");
    let unknown = b
        .settle(revision(&b), &o, physical_receipt(&p, &c, pending, 2), &h)
        .unwrap();
    assert_eq!(unknown.value()["outcome"], "outcome_unknown");
    assert_eq!(unknown.value()["terminal"], false);
    let mut confirmed = started();
    confirmed["cancel"] = json!("confirmed");
    confirmed["exit"] = json!("signal");
    let terminal = b
        .settle(revision(&b), &o, physical_receipt(&p, &c, confirmed, 3), &h)
        .unwrap();
    assert_eq!(terminal.value()["outcome"], "failure");
    assert_eq!(terminal.value()["facts"]["start"], "started");
    assert!(!terminal.value()["receipt_digest"].is_null());
}

#[test]
fn correction_f01_store_rejects_receipt_rewrites_at_matching_revisions() {
    for (old_exit, new_exit, new_start, error) in [
        ("nonzero", "zero", "started", "binding_mismatch"),
        ("signal", "unknown", "started", "binding_mismatch"),
        ("unknown", "unknown", "possible_start", "invalid_transition"),
    ] {
        let h = Host::new();
        let mut b = broker(&h);
        admit(&mut b, &h, &fixture("public-request")).unwrap();
        let o = owner(&b);
        let p = issue(&mut b, &h, &o).unwrap();
        let mut e = FakeConsumer::new(record(h.p["components"]["supervisor"].clone(), "component"))
            .unwrap();
        let c = consume(&mut b, &h, &mut e, &p, &o).unwrap();
        let shared = b.into_store();
        let mut a = Broker::new(shared.clone());
        let mut b = Broker::new(shared);
        let mut original = started();
        original["exit"] = json!(old_exit);
        original["cleanup"] = json!("unknown");
        a.settle(revision(&a), &o, physical_receipt(&p, &c, original, 2), &h)
            .unwrap();
        let mut rewritten = started();
        rewritten["exit"] = json!(new_exit);
        rewritten["start"] = json!(new_start);
        rewritten["cleanup"] = json!("unknown");
        let replacement = physical_receipt(&p, &c, rewritten, 3);
        assert_eq!(
            a.settle(revision(&a), &o, replacement.clone(), &h),
            Err(error)
        );
        b.settle(revision(&b), &o, replacement, &h).unwrap();
        let parent = a.store().snapshot().unwrap();
        let candidate = b.store().snapshot().unwrap();
        assert_eq!(parent.revision(), candidate.revision());
        parent.validate().unwrap();
        candidate.validate().unwrap();
        assert_eq!(parent.validate_successor(&candidate), Err(error));
        let mut store = a.into_store();
        assert_eq!(
            store.transaction(parent.revision(), |s| {
                *s = candidate;
                Ok(())
            }),
            Err(error)
        );
        assert_eq!(store.snapshot().unwrap(), parent);
        let mut a = Broker::new(store);
        if old_exit == "nonzero" {
            assert_eq!(
                a.settle(revision(&a), &o, physical_receipt(&p, &c, started(), 4), &h),
                Err("binding_mismatch")
            );
            let mut known = started();
            known["exit"] = json!("nonzero");
            let receipt = physical_receipt(&p, &c, known, 4);
            let t2 = a.settle(revision(&a), &o, receipt.clone(), &h).unwrap();
            assert_eq!(t2.value()["outcome"], "failure");
            assert_eq!(a.settle(revision(&a), &o, receipt, &h).unwrap(), t2);
        }
    }
}

#[test]
fn correction_f02_permit_window_edges_are_atomic_and_consumable() {
    for skew in [0, 1, 10, 100] {
        for delta in [0, 1, 2 * skew, 2 * skew + 1] {
            let mut h = Host::new();
            h.p["authority"]["max_clock_skew_ms"] = json!(skew);
            let now = 300;
            h.now.set(now);
            let mut b = broker(&h);
            admit(&mut b, &h, &fixture("public-request")).unwrap();
            let o = owner(&b);
            let before = b.store().snapshot().unwrap();
            let result = b.issue(
                revision(&b),
                &o,
                "short-a",
                "short-nonce",
                now + delta,
                None,
                &h,
            );
            let p = if delta <= 2 * skew {
                assert_eq!(
                    result.as_ref().err(),
                    Some(&"authority_denied"),
                    "skew={skew} delta={delta}"
                );
                assert_eq!(b.store().snapshot().unwrap(), before);
                assert!(!b.status(&o, &h).unwrap().possible_start());
                // Failed issuance cannot burn nonce/attempt IDs or prevent a normal T1.
                b.issue(
                    revision(&b),
                    &o,
                    "short-a",
                    "short-nonce",
                    now + 2 * skew + 1,
                    None,
                    &h,
                )
                .unwrap()
            } else {
                result.unwrap()
            };
            let mut e =
                FakeConsumer::new(record(h.p["components"]["supervisor"].clone(), "component"))
                    .unwrap();
            if skew > 0 {
                h.now.set(now + skew - 1);
                assert!(e.consume(&p, &h).is_err());
            }
            h.now.set(now + skew);
            assert!(matches!(e.consume(&p, &h), Ok(Consumption::First(_))));
            h.now.set(now + 2 * skew + 1);
            assert!(matches!(e.consume(&p, &h), Ok(Consumption::Existing(_))));
        }
    }
    // Auditor's exact impossible-window example retains the prestart path.
    let h = Host::new();
    let mut b = broker(&h);
    admit(&mut b, &h, &fixture("public-request")).unwrap();
    let o = owner(&b);
    assert_eq!(
        b.issue(revision(&b), &o, "short-a", "short-nonce", 311, None, &h)
            .err(),
        Some("authority_denied")
    );
    let t2 = b
        .prestart(
            revision(&b),
            &o,
            "preparation_failed",
            &"0".repeat(64),
            prestart(false),
            &h,
        )
        .unwrap();
    assert_eq!(t2.value()["outcome"], "failure");
    assert!(t2.value()["attempt_id"].is_null());
}

#[test]
fn correction_f02_window_intersects_grant_delegation_and_deadline() {
    for source in ["grant", "delegation", "deadline"] {
        for cutoff in [311, 320, 321] {
            let mut h = Host::new();
            let mut q = fixture("public-request");
            match source {
                "grant" => h.p["authority"]["grant"]["expires_ms"] = json!(cutoff),
                "delegation" => {
                    h.p["authority"]["membership_mode"] = json!("coordinated");
                    h.p["authority"]["membership_authority"] = json!("coordinator-a");
                    h.p["authority"]["grant"]["issuer"] = json!("coordinator-a");
                    h.p["authority"]["delegation_ref"] = json!("delegation-a");
                    h.delegation_expires = Some(cutoff);
                }
                "deadline" => {
                    q["bounds"]["lifetime"]["deadline_ms"] = json!(cutoff);
                    for path in [
                        "/bounds/lifetime/deadline_ms",
                        "/authority/grant/ceiling/lifetime/deadline_ms",
                        "/authority/local_ceiling/lifetime/deadline_ms",
                        "/authority/workspace_ceiling/lifetime/deadline_ms",
                        "/authority/run_as_ceiling/lifetime/deadline_ms",
                    ] {
                        *h.p.pointer_mut(path).unwrap() = json!(cutoff);
                    }
                }
                _ => unreachable!(),
            }
            let mut b = broker(&h);
            admit(&mut b, &h, &q).unwrap();
            let o = owner(&b);
            let before = b.store().snapshot().unwrap();
            // Delegation expiry can be earlier than the requested permit expiry.
            let expires = if source == "delegation" { 4000 } else { cutoff };
            let result = b.issue(
                revision(&b),
                &o,
                "bounded-a",
                "bounded-nonce",
                expires,
                None,
                &h,
            );
            if cutoff <= 320 {
                assert_eq!(
                    result.as_ref().err(),
                    Some(&"authority_denied"),
                    "{source} cutoff={cutoff}"
                );
                assert_eq!(b.store().snapshot().unwrap(), before);
            } else {
                let p = result.unwrap();
                let mut e =
                    FakeConsumer::new(record(h.p["components"]["supervisor"].clone(), "component"))
                        .unwrap();
                h.now.set(310);
                assert!(
                    matches!(e.consume(&p, &h), Ok(Consumption::First(_))),
                    "{source}"
                );
            }
        }
    }
}

#[test]
fn late_cancellation_preserves_completed_physical_truth() {
    let h = Host::new();
    let mut b = broker(&h);
    admit(&mut b, &h, &fixture("public-request")).unwrap();
    let o = owner(&b);
    let p = issue(&mut b, &h, &o).unwrap();
    let mut endpoint =
        FakeConsumer::new(record(h.p["components"]["supervisor"].clone(), "component")).unwrap();
    let c = consume(&mut b, &h, &mut endpoint, &p, &o).unwrap();
    let mut pending = started();
    pending["start"] = json!("possible_start");
    pending["exit"] = json!("unknown");
    pending["cleanup"] = json!("unknown");
    pending["output"] = json!("unknown");
    pending["residue"] = json!("unknown");
    b.settle(revision(&b), &o, physical_receipt(&p, &c, pending, 2), &h).unwrap();
    // The original writer finishes before the broker learns revocation/cancel.
    let receipt = physical_receipt(&p, &c, started(), 3);
    b.cancel(revision(&b), &o, &h).unwrap();
    let terminal = b.settle(revision(&b), &o, receipt.clone(), &h).unwrap();
    assert_eq!(terminal.value()["outcome"], "success");
    assert_eq!(terminal.value()["facts"]["cancel"], "none");
    assert!(b.status(&o, &h).unwrap().cancel_requested());
    assert_eq!(b.settle(revision(&b), &o, receipt, &h).unwrap(), terminal);
    assert!(issue(&mut b, &h, &o).is_err());
}
