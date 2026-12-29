//! Pure inspection projections over the existing corpus and retry-fence
//! fixtures. Each state validates; no installed store or endpoint is touched.
use super::*;
use crate::{broker::Broker,plan::{Resolution,ResolvedPlan},retry_collection::tests as fixture};
use climax_contracts::{canonical::{hex,raw_digest},wire};
use serde_json::{Value,json};

fn report(state:&DomainState)->Value {
    inspected_completion_bounds(state,&RecoveryFloor::of(state,"f".repeat(64)),true,false).unwrap()
}

fn terminal()->DomainState {
    let mut state=fixture::original();let f=fixture::fixture();
    let op=state.operations.get_mut("operation-a").unwrap();
    let mut consumed=f["consumption"].clone();
    consumed["permit_digest"]=json!(wire::digest("permit",op.attempts[0].permit.value()).unwrap());
    let mut receipt=f["receipt"].clone();receipt["plan_digest"]=json!(op.plan.digest());
    receipt["consumption_digest"]=json!(wire::digest("consumption",&consumed).unwrap());
    for stream in ["stdout","stderr"] {
        receipt[stream]=json!({"retained_bytes":0,"digest":raw_digest(b"")});
    }
    let mut settlement=f["t2"].clone();settlement["plan_digest"]=json!(op.plan.digest());
    settlement["receipt_digest"]=json!(wire::digest("receipt",&receipt).unwrap());
    settlement["facts"]=receipt["facts"].clone();
    op.attempts[0].consumption=Some(wire::record(consumed,"consumption").unwrap());
    op.attempts[0].receipt=Some(wire::record(receipt,"receipt").unwrap());
    op.attempts[0].settlement=Some(wire::record(settlement.clone(),"t2").unwrap());
    op.settlement=Some(wire::record(settlement,"t2").unwrap());
    state.validate().unwrap();state
}

#[test]
fn terminal_history_only_completes_after_durable_broker_eof() {
    let mut state=terminal();let before=state.clone();
    let report=report(&state);let row=&report["originals"][0];
    assert_eq!(report["schema"],"climax.broker-completion-bounds/1");
    assert_eq!(row["original"],crate::production::capacity::original(&state.operations["operation-a"]));
    assert_eq!(row["terminal"],true);assert_eq!(row["completion"],false);
    assert_eq!(row["retirement"],Value::Null);
    assert_eq!(row["attempts"][0]["quiescent"],true);
    assert_eq!(row["attempts"][0]["output_proven"],true);
    assert_eq!(row["attempts"][0]["collection"],Value::Null);
    assert_eq!(state,before);
    let op=&state.operations["operation-a"];
    let owner=op.plan().value()["owner"].clone();let receipt=op.attempts()[0].receipt().unwrap().value().clone();
    crate::output_collection::record(&mut state,&owner,&json!("attempt-a"),
        &json!({"cursor":0,"next_cursor":0,"stdout_hex":"","stderr_hex":"","eof":true}),
        &receipt,&fixture::floor()).unwrap();
    state.validate().unwrap();
    let report=inspected_completion_bounds(&state,&RecoveryFloor::of(&state,"f".repeat(64)),true,false).unwrap();
    assert_eq!(report["originals"][0]["completion"],true);
    assert_eq!(report["originals"][0]["attempts"][0]["collection"]["eof"],true);
    assert!(crate::output_collection::retirement(&state,&owner).unwrap().is_some());
    let proof=&report["originals"][0]["retirement"];
    assert_eq!(proof["original"],report["originals"][0]["original"]);
    assert_eq!(proof["floor_published"],true);
    let other=inspected_completion_bounds(&state,&RecoveryFloor::of(&state,"a".repeat(64)),true,false).unwrap();
    assert_ne!(proof["receipts_sha256"],other["originals"][0]["retirement"]["receipts_sha256"]);
    let stale=inspected_completion_bounds(&state,&RecoveryFloor::of(&state,"f".repeat(64)),false,false).unwrap();
    assert_eq!(stale["originals"][0]["completion"],true);
    assert_eq!(stale["originals"][0]["retirement"],Value::Null);
}

#[test]
fn prior_absence_proof_and_new_unconsumed_attempt_are_both_reported() {
    let state=fixture::original();let fence=fixture::fence(&state);let proof=fixture::recovery(&state,&fence);
    let owner=proof.owner.clone();let host=fixture::Host {owner:owner.clone(),allowed:true};
    let mut broker=Broker::new(MemoryStore::preview(state).unwrap());
    broker.authorize_retry_observed(0,&owner,proof,&host,Some((&fence,&fixture::floor()))).unwrap();
    let mut state=broker.store().snapshot().unwrap();
    let mut permit=state.operations["operation-a"].attempts[0].permit.value().clone();
    permit["attempt_id"]=json!("attempt-b");permit["nonce"]=json!("nonce-b");
    let op=state.operations.get_mut("operation-a").unwrap();
    op.attempts.push(crate::store::Attempt {permit:wire::record(permit,"t1").unwrap(),
        consumption:None,receipt:None,settlement:None,recoveries:vec![]});
    state.attempt_ids.insert("attempt-b".into());state.nonces.insert("nonce-b".into());
    state.validate().unwrap();
    let report=report(&state);let row=&report["originals"][0];
    assert_eq!(row["completion"],false);assert_eq!(row["attempts"].as_array().unwrap().len(),2);
    assert_eq!(row["attempts"][0]["attempt_id"],"attempt-a");
    assert_eq!(row["attempts"][0]["collection"]["evidence_kind"],"retry_fence");
    assert_eq!(row["attempts"][1]["attempt_id"],"attempt-b");
    assert_eq!(row["attempts"][1]["permit_consumed"],false);
    assert_eq!(row["attempts"][1]["collection"],Value::Null);
}

#[test]
fn admitted_old_plan_without_supervisor_attempt_retains_its_command_bound() {
    let mut state=fixture::original();let old=&state.operations["operation-a"];
    let mut request=old.plan.request().value().clone();
    request["invocation"]["commands"]=json!(vec![request["invocation"]["commands"][0].clone();64]);
    let p=old.plan.value();
    let plan=ResolvedPlan::resolve(wire::record(request,"public-request").unwrap(),&Resolution {
        operation_id:"operation-a".into(),identity:p["identity"].clone(),authority:p["authority"].clone(),
        components:p["components"].clone(),material_inputs:p["material_inputs"].clone(),
        executable_digests:vec![p["invocation"]["commands"][0]["executable_digest"].as_str().unwrap().into();64],
        locks:old.t0.value()["locks"].clone(),now_ms:p["created_ms"].as_i64().unwrap()}).unwrap();
    let mut t0=old.t0.value().clone();t0["plan_digest"]=json!(plan.digest());
    t0["request_fingerprint"]=plan.value()["request_fingerprint"].clone();
    t0["invocation_digest"]=plan.value()["invocation_digest"].clone();
    let slot=t0["retry_slot"].as_str().unwrap().to_owned();let mut claim=state.claims[&slot].value().clone();
    claim["request_fingerprint"]=plan.value()["request_fingerprint"].clone();
    claim["original_request_hex"]=json!(hex(plan.request().original_bytes()));
    state.claims.insert(slot,wire::record(claim,"retry-claim").unwrap());
    let op=state.operations.get_mut("operation-a").unwrap();
    op.plan=plan;op.t0=wire::record(t0,"t0").unwrap();op.attempts.clear();
    state.attempt_ids.clear();state.nonces.clear();state.validate().unwrap();
    let report=report(&state);
    assert_eq!(report["originals"][0]["commands"],64);
    assert_eq!(report["originals"][0]["attempts"],json!([]));
    assert_eq!(report["originals"][0]["completion"],false);
}
