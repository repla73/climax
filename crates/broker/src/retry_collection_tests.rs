//! Synthetic original fence facts, then real domain/SQLite publication tests.
//! These fixtures do not claim cryptographic evidence from an installed store.
use super::*;
use crate::{broker::Broker,plan::{CheckStage,Control,CurrentFacts,HostAuthority,ResolvedPlan,Resolution},
    store::{DomainStore,MemoryStore}};
use climax_contracts::{schema::Record,wire};
pub(crate) fn fixture()->Value {
    serde_json::from_str::<Value>(include_str!("../../../tests/conformance/climax/v1/corpus.json"))
        .unwrap()["fixtures"].clone()
}
pub(crate) fn original()->DomainState {
    let c=fixture();let mut p=c["plan"].clone();let mut q=c["public-request"].clone();
    let recovery=json!({"classification":"query_before_retry","native_key":null,
        "query_contract":climax_ipc::absence_query(),"complete_predicate":"4".repeat(64),
        "absent_predicate":climax_ipc::absence_predicate()});
    q["bounds"]["recovery"]=recovery.clone();p["bounds"]["recovery"]=recovery.clone();
    for path in ["/authority/grant/ceiling/recovery","/authority/local_ceiling/recovery",
        "/authority/workspace_ceiling/recovery","/authority/run_as_ceiling/recovery"] {
        *p.pointer_mut(path).unwrap()=recovery.clone();
    }
    let request=wire::record(q,"public-request").unwrap();
    let plan=ResolvedPlan::resolve(request,&Resolution {operation_id:"operation-a".into(),
        identity:p["identity"].clone(),authority:p["authority"].clone(),components:p["components"].clone(),
        material_inputs:p["material_inputs"].clone(),executable_digests:p["invocation"]["commands"].as_array().unwrap()
            .iter().map(|c|c["executable_digest"].as_str().unwrap().into()).collect(),
        locks:c["t0"]["locks"].clone(),now_ms:p["created_ms"].as_i64().unwrap()}).unwrap();
    let p=plan.value();let mut t0=c["t0"].clone();let mut permit=c["t1"].clone();
    t0["plan_digest"]=json!(plan.digest());t0["request_fingerprint"]=p["request_fingerprint"].clone();
    permit["plan_digest"]=json!(plan.digest());
    let mut claim=c["retry-claim"].clone();claim["request_fingerprint"]=p["request_fingerprint"].clone();
    claim["kind"]=json!("local_owner");claim["owner"]=p["owner"].clone();claim["source"]=Value::Null;
    claim["source_route_generation"]=p["identity"]["broker"]["generation"].clone();
    claim["original_request_hex"]=json!(hex(plan.request().original_bytes()));
    let mut state=MemoryStore::new(wire::record(p["components"]["broker"].clone(),"component").unwrap(),vec![],true)
        .unwrap().snapshot().unwrap();
    state.claims.insert(t0["retry_slot"].as_str().unwrap().into(),wire::record(claim,"retry-claim").unwrap());
    state.nonces.insert("nonce-a".into());state.attempt_ids.insert("attempt-a".into());state.sequence=11;
    state.operations.insert("operation-a".into(),Operation {plan,t0:wire::record(t0,"t0").unwrap(),
        attempts:vec![Attempt {permit:wire::record(permit,"t1").unwrap(),consumption:None,receipt:None,
            settlement:None,recoveries:vec![]}],prestart:None,settlement:None,cancel_requested:false,retry_actor:None});
    state.validate().unwrap();state
}
pub(crate) fn fence(state:&DomainState)->Value {
    let op=&state.operations["operation-a"];let p=op.plan().value();let a=&op.attempts()[0];
    json!({"schema":"climax.local-fence/1","request":{"schema":"climax.local-fence-request/1",
        "sender":p["components"]["broker"],"recipient":p["components"]["supervisor"],"kind":"retry",
        "plan_hex":hex(op.plan().record().original_bytes()),"t0_hex":hex(op.t0().original_bytes()),
        "permit_hex":hex(a.permit().original_bytes()),"attempt_id":"attempt-a","disposition":null,
        "reason_digest":raw_digest(b"retry-actor"),"query_contract":climax_ipc::absence_query(),
        "absent_predicate":climax_ipc::absence_predicate()},
        "writer":p["components"]["supervisor"],"owner":p["owner"],"plan_digest":op.plan().digest(),
        "t0_sequence":op.t0().value()["sequence"],"sequence":7,"observed_ms":7500,
        "no_consumption":true,"dispatch_fenced":true,"cleanup":"proven","residue":"none"})
}
pub(crate) fn recovery(state:&DomainState,fence:&Value)->RecoveryProof {
    let op=&state.operations["operation-a"];
    RecoveryProof {owner:op.plan().value()["owner"].clone(),plan_digest:op.plan().digest(),
        attempt_id:"attempt-a".into(),actor:"retry-actor".into(),proof_ref:raw_digest(&canonical(fence).unwrap()),
        query_contract:json!(climax_ipc::absence_query()),absent_predicate:json!(climax_ipc::absence_predicate())}
}
pub(crate) fn floor()->Value {json!({"sequence":9,"digest":"f".repeat(64)})}
pub(crate) struct Host {pub owner:Value,pub allowed:bool}
impl HostAuthority for Host {
    fn authenticate_retry(&self,_:&Record,_:&[u8])->Result<()> {Err("fixture_unused")}
    fn resolve(&self,_:&Record)->Result<Resolution> {Err("fixture_unused")}
    fn current(&self,p:&ResolvedPlan,locks:&Value,_:CheckStage)->Result<CurrentFacts> {
        Ok(CurrentFacts {identity:p.value()["identity"].clone(),authority:p.value()["authority"].clone(),
            components:p.value()["components"].clone(),material_inputs:p.value()["material_inputs"].clone(),
            locks:locks.clone(),now_ms:7500,trusted_time:true,ready:true,approval_plan_digest:Some(p.digest()),
            delegation:None,max_permit_lifetime_ms:10_000})
    }
    fn authorize_control(&self,p:&ResolvedPlan,_:Control)->Result<()> {require(p.value()["owner"]==self.owner,"foreign_owner")}
    fn verify_evidence(&self,_:&ResolvedPlan,_:&Record)->Result<()> {Err("fixture_unused")}
    fn compare_legacy(&self,_:&Record,_:&[u8])->Result<bool> {Err("fixture_unused")}
    fn verify_absence(&self,_:&ResolvedPlan,_:&RecoveryProof)->Result<()> {require(self.allowed,"authority_denied")}
    fn authorize_retry_actor(&self,_:&ResolvedPlan,actor:&str)->Result<()> {require(self.allowed && actor=="retry-actor","authority_denied")}
}
#[test]
fn retry_collection_is_atomic_with_original_authorization() {
    let state=original();let f=fence(&state);let proof=recovery(&state,&f);let owner=proof.owner.clone();
    let mut b=Broker::new(MemoryStore::preview(state.clone()).unwrap());let mut host=Host {owner:owner.clone(),allowed:false};
    assert!(b.authorize_retry_observed(0,&owner,proof.clone(),&host,Some((&f,&floor()))).is_err());
    assert_eq!(b.store().snapshot().unwrap(),state);host.allowed=true;
    let mut wrong=floor();wrong["sequence"]=json!(6);
    assert!(b.authorize_retry_observed(0,&owner,proof.clone(),&host,Some((&f,&wrong))).is_err());
    assert_eq!(b.store().snapshot().unwrap(),state);
    b.authorize_retry_observed(0,&owner,proof,&host,Some((&f,&floor()))).unwrap();
    let next=b.store().snapshot().unwrap();assert_eq!(next.revision(),1);
    let row=next.output_collections.values().next().unwrap();assert!(atomic_successor(&state,&next,row).unwrap());
    assert_eq!(next.operations["operation-a"].t0(),state.operations["operation-a"].t0());
    assert_eq!(next.operations["operation-a"].attempts()[0].permit(),state.operations["operation-a"].attempts()[0].permit());
    assert!(next.operations["operation-a"].attempts()[0].receipt().is_none());
    assert!(crate::output_collection::retirement(&next,&owner).unwrap().is_none());
    let mut extra=next.clone();extra.operations.get_mut("operation-a").unwrap().cancel_requested=true;
    assert!(!atomic_successor(&state,&extra,row).unwrap());
}
#[test]
fn retry_collection_needs_exact_native_proof_and_refuses_missing_receipt_inference() {
    let initial=original();let owner=initial.operations["operation-a"].plan().value()["owner"].clone();
    let f=fence(&initial);let mut state=initial.clone();
    assert!(record(&mut state,&owner,&json!("attempt-a"),&f,&floor()).is_err());
    assert_eq!(state,initial);
    state.operations.get_mut("operation-a").unwrap().attempts[0].recoveries.push(recovery(&initial,&f));
    let proof_only=state.clone();assert!(missing(&state,&owner).unwrap().is_some());
    for (field,value) in [("no_consumption",json!(false)),("dispatch_fenced",json!(false)),
        ("observed_ms",json!(0)),("owner",Value::Null),("sequence",json!(10))] {
        let mut bad=f.clone();bad[field]=value;
        // Even matching the supplied hash cannot bypass native fence semantics.
        let proof=recovery(&state,&bad);state.operations.get_mut("operation-a").unwrap().attempts[0].recoveries=vec![proof];
        assert!(record(&mut state,&owner,&json!("attempt-a"),&bad,&floor()).is_err(),"{field}");
    }
    state=proof_only;record(&mut state,&owner,&json!("attempt-a"),&f,&floor()).unwrap();
    assert!(missing(&state,&owner).unwrap().is_none());let after=state.clone();
    for _ in 0..50 {record(&mut state,&owner,&json!("attempt-a"),&f,&floor()).unwrap();}
    assert_eq!(state,after);
    let mut invalid=after.clone();let row=invalid.output_collections.values_mut().next().unwrap();
    row["receipt_sha256"]=json!("a".repeat(64));assert!(invalid.validate().is_err());
    let mut consumed=after.clone();consumed.operations.get_mut("operation-a").unwrap().attempts[0].consumption=
        Some(wire::record(fixture()["consumption"].clone(),"consumption").unwrap());
    assert!(consumed.validate().is_err());
}
