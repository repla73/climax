//! Pure charging classification over the existing corpus operation fixture.
//! Policy values below isolate publication fields; they are not authenticated
//! publications and these tests do not replace native successor validation.
use super::*;
use crate::{retry_collection::tests as fixture,store::MemoryStore};
use climax_contracts::wire;

fn retained()->DomainState {
    let mut state=fixture::original();
    state.native_policy=Some(json!({"selected":{"revision":1},"revision":1,"last_now_ms":1,
        "evidence_owners":{},"results":{},"trust":{"key":"retained"},
        "delegation":null,"quarantine":false}));
    state
}
fn replacement(before:&DomainState)->DomainState {
    let mut next=before.clone();next.revision+=1;
    let p=next.native_policy.as_mut().unwrap();
    p["selected"]=json!({"revision":2});p["revision"]=json!(2);p["last_now_ms"]=json!(2);
    next
}
fn classified(before:&DomainState,next:&DomainState)->climax_contracts::Result<&'static str> {
    charge(before,next).map(|(kind,_)|kind)
}

#[test]
fn policy_replacement_only_cancellation_is_maintenance() {
    let mut before=retained();
    let next=replacement(&before);
    assert_eq!(classified(&before,&next),Ok("maintenance"));
    before.operations.get_mut("operation-a").unwrap().retry_actor=Some("retry-actor".into());
    let mut next=replacement(&before);
    let op=next.operations.get_mut("operation-a").unwrap();op.cancel_requested=true;op.retry_actor=None;
    assert_eq!(classified(&before,&next),Ok("maintenance"));
    // The classifier sees every retained key, not only the first changed one.
    // The cloned row is a projection fixture, not a second admitted operation.
    let mut two=before.clone();two.operations.insert("second-projection".into(),before.operations["operation-a"].clone());
    let mut next=replacement(&two);
    for op in next.operations.values_mut() {op.cancel_requested=true;op.retry_actor=None;}
    assert_eq!(classified(&two,&next),Ok("maintenance"));
    assert_eq!(before.operations["operation-a"].cancel_requested,false);
    assert_eq!(before.operations["operation-a"].retry_actor.as_deref(),Some("retry-actor"));
}

#[test]
fn continuity_replacement_and_local_trust_change_are_bounded_maintenance() {
    for field in ["session_continuity_revision","session_continuity_version"] {
        let before=retained();let mut next=before.clone();next.revision+=1;
        next.native_policy.as_mut().unwrap()[field]=json!(2);
        next.native_policy.as_mut().unwrap()["revision"]=json!(2);
        next.operations.get_mut("operation-a").unwrap().cancel_requested=true;
        assert_eq!(classified(&before,&next),Ok("maintenance"),"{field}");
    }
    let before=retained();let mut next=before.clone();
    let p=next.native_policy.as_mut().unwrap();p["selected"]=Value::Null;
    p["trust"]=json!({"key":"new"});p["quarantine"]=json!(true);p["revision"]=json!(2);
    assert_eq!(classified(&before,&next),Ok("maintenance"));
    next.operations.get_mut("operation-a").unwrap().cancel_requested=true;
    assert_eq!(classified(&before,&next),Err("capacity_mixed_policy_unsupported"));
}

#[test]
fn clock_and_admission_bookkeeping_do_not_select_policy_maintenance() {
    let before=retained();let mut next=before.clone();
    next.native_policy.as_mut().unwrap()["last_now_ms"]=json!(2);
    next.operations.get_mut("operation-a").unwrap().cancel_requested=true;
    assert_eq!(classified(&before,&next),Ok("operation"));
    let mut empty=MemoryStore::new(before.broker().clone(),vec![],true).unwrap().snapshot().unwrap();
    empty.native_policy=before.native_policy.clone();
    let mut admitted=empty.clone();
    admitted.operations=before.operations.clone();
    admitted.native_policy.as_mut().unwrap()["evidence_owners"]["authorization-a"]=json!("operation-a");
    admitted.native_policy.as_mut().unwrap()["last_now_ms"]=json!(2);
    assert_eq!(classified(&empty,&admitted),Ok("admit"));
}

#[test]
fn mixed_policy_replacement_rejects_every_other_domain_or_operation_change() {
    let before=retained();let records=fixture::fixture();
    for mutation in ["grant","consumption","receipt","attempt_settlement","operation_settlement",
        "prestart","recovery","collection","new_operation","removed_operation","sequence",
        "claim","nonce","attempt_id","alias","legacy_link","policy_selection","fence","owner",
        "new_retry_actor","changed_t0"] {
        let mut next=replacement(&before);
        match mutation {
            "grant"=> {let a=next.operations["operation-a"].attempts[0].clone();next.operations.get_mut("operation-a").unwrap().attempts.push(a);},
            "consumption"=>next.operations.get_mut("operation-a").unwrap().attempts[0].consumption=Some(wire::record(records["consumption"].clone(),"consumption").unwrap()),
            "receipt"=>next.operations.get_mut("operation-a").unwrap().attempts[0].receipt=Some(wire::record(records["receipt"].clone(),"receipt").unwrap()),
            "attempt_settlement"=>next.operations.get_mut("operation-a").unwrap().attempts[0].settlement=Some(wire::record(records["t2"].clone(),"t2").unwrap()),
            "operation_settlement"=>next.operations.get_mut("operation-a").unwrap().settlement=Some(wire::record(records["t2"].clone(),"t2").unwrap()),
            "prestart"=>next.operations.get_mut("operation-a").unwrap().prestart=Some(wire::record(records["receipt"].clone(),"receipt").unwrap()),
            "recovery"=>next.operations.get_mut("operation-a").unwrap().attempts[0].recoveries.push(fixture::recovery(&before,&fixture::fence(&before))),
            "collection"=> {next.output_collections.insert("changed".into(),json!({"owner":records["plan"]["owner"]}));},
            "new_operation"=> {next.operations.insert("new".into(),before.operations["operation-a"].clone());},
            "removed_operation"=> {next.operations.clear();},
            "sequence"=>next.sequence+=1,
            "claim"=>next.claims.clear(),
            "nonce"=> {next.nonces.insert("new".into());},
            "attempt_id"=> {next.attempt_ids.insert("new".into());},
            "alias"=> {next.retry_aliases.insert("new".into(),"new".into());},
            "legacy_link"=>next.legacy_links.push(json!({})),
            "policy_selection"=>next.policy_selection=Some(json!({})),
            "fence"=>next.fence_complete=!next.fence_complete,
            "owner"=> {let mut owner=next.broker.value().clone();owner["store_uuid"]=json!("foreign");next.broker=wire::record(owner,"component").unwrap();},
            "new_retry_actor"=>next.operations.get_mut("operation-a").unwrap().retry_actor=Some("new".into()),
            "changed_t0"=> {let mut t0=next.operations["operation-a"].t0.value().clone();t0["sequence"]=json!(t0["sequence"].as_u64().unwrap()+1);next.operations.get_mut("operation-a").unwrap().t0=wire::record(t0,"t0").unwrap();},
            _=>unreachable!(),
        }
        assert_eq!(classified(&before,&next),Err("capacity_mixed_policy_unsupported"),"{mutation}");
    }
}

#[test]
fn cancellation_policy_rejects_accounting_changes_and_cancellation_regression() {
    let before=retained();
    for field in ["evidence_owners","results","offline","trust","quarantine"] {
        let mut next=replacement(&before);next.operations.get_mut("operation-a").unwrap().cancel_requested=true;
        next.native_policy.as_mut().unwrap()[field]=json!({"unrelated":"change"});
        assert_eq!(classified(&before,&next),Err("capacity_mixed_policy_unsupported"),"{field}");
    }
    let mut cancelled=before.clone();cancelled.operations.get_mut("operation-a").unwrap().cancel_requested=true;
    let mut next=replacement(&cancelled);next.operations.get_mut("operation-a").unwrap().cancel_requested=false;
    assert_eq!(classified(&cancelled,&next),Err("capacity_mixed_policy_unsupported"));
}
