//! Empty output is certified only by the exact original native absence fence.
//! RecoveryProof alone authorizes no new EOF: the authenticated adapter must
//! observe the retained fence, including its original T0/T1 and protected floor.
use crate::{decisions::require,plan::RecoveryProof,store::{Attempt,DomainState,Operation}};
use climax_contracts::{Result,canonical::{canonical,hex,raw_digest},schema::validate};
use serde_json::{json,Value};

fn proof<'a>(op:&Operation,a:&'a Attempt,hash:&Value)->Result<&'a RecoveryProof> {
    let p=op.plan().value();let r=&p["bounds"]["recovery"];
    require(p["components"]["helper"].is_null() && a.consumption().is_none()
        && a.receipt().is_none() && a.settlement().is_none()
        && r["classification"]=="query_before_retry"
        && r["query_contract"]==climax_ipc::absence_query()
        && r["absent_predicate"]==climax_ipc::absence_predicate(),"collection_absence")?;
    a.recoveries.iter().find(|proof| proof.owner==p["owner"]
        && proof.plan_digest==op.plan().digest() && proof.attempt_id==a.permit().value()["attempt_id"]
        && *hash==proof.proof_ref && proof.query_contract==r["query_contract"]
        && proof.absent_predicate==r["absent_predicate"]).ok_or("collection_absence")
}
pub(crate) fn validate_row(op:&Operation,a:&Attempt,row:&Value)->Result<()> {
    validate(&row["receipt_sha256"],"digest")?;
    proof(op,a,&row["receipt_sha256"])?;
    require(row["evidence_kind"]=="retry_fence" && row["cursor"]==0
        && row["stdout_bytes"]==0 && row["stderr_bytes"]==0 && row["eof"]==true
        && row["last_batch"]["output_digest"]==climax_contracts::wire::digest("output",&empty())?,
        "collection_absence")
}
fn empty()->Value {json!({"cursor":0,"next_cursor":0,"stdout_hex":"","stderr_hex":"","eof":true})}
pub(crate) fn record(state:&mut DomainState,owner:&Value,attempt:&Value,fence:&Value,floor:&Value)->Result<()> {
    let op=state.operation(owner)?;let p=op.plan().value();
    let a=op.attempts().iter().find(|a|a.permit().value()["attempt_id"]==*attempt).ok_or("collection_attempt")?;
    let hash=json!(raw_digest(&canonical(fence)?));proof(op,a,&hash)?;
    super::output_collection::fields(fence,&["schema","request","writer","owner","plan_digest","t0_sequence",
        "sequence","observed_ms","no_consumption","dispatch_fenced","cleanup","residue"])?;
    super::output_collection::fields(floor,&["sequence","digest"])?;
    validate(&floor["sequence"],"uint")?;validate(&floor["digest"],"digest")?;
    validate(&fence["sequence"],"positive")?;validate(&fence["observed_ms"],"uint")?;
    validate(&fence["request"]["reason_digest"],"digest")?;
    let online=p["schema"]=="climax.plan/2";
    let request=json!({"schema":if online{"climax.local-fence-request/2"}else{"climax.local-fence-request/1"},
        "sender":p["components"]["broker"],"recipient":p["components"]["supervisor"],"kind":"retry",
        "plan_hex":hex(op.plan().record().original_bytes()),"t0_hex":hex(op.t0().original_bytes()),
        "permit_hex":hex(a.permit().original_bytes()),"attempt_id":attempt,"disposition":null,
        "reason_digest":fence["request"]["reason_digest"],"query_contract":climax_ipc::absence_query(),
        "absent_predicate":climax_ipc::absence_predicate()});
    require(fence["schema"]==if online{"climax.local-fence/2"}else{"climax.local-fence/1"}
        && fence["request"]==request && fence["owner"]==*owner
        && fence["writer"]==p["components"]["supervisor"] && fence["plan_digest"]==op.plan().digest()
        && fence["t0_sequence"]==op.t0().value()["sequence"]
        && fence["sequence"].as_u64()<=floor["sequence"].as_u64()
        && fence["observed_ms"].as_i64().ok_or("collection_absence")?
            - crate::decisions::num(&p["authority"]["max_clock_skew_ms"])
            >= crate::decisions::num(&a.permit().value()["expires_ms"])
        && fence["no_consumption"]==true && fence["dispatch_fenced"]==true
        && fence["cleanup"]=="proven" && fence["residue"]=="none","collection_absence")?;
    let key=super::output_collection::key(owner,attempt)?;
    if let Some(row)=state.output_collections.get(&key) {
        validate_row(op,a,row)?;
        require(row["receipt_sha256"]==hash,"collection_replay_conflict")?;
        return Ok(());
    }
    let last=json!({"cursor":0,"next_cursor":0,"stdout_bytes":0,"stderr_bytes":0,
        "eof":true,"output_digest":climax_contracts::wire::digest("output",&empty())?});
    let row=json!({"schema":"climax.broker-output-collection/1","evidence_kind":"retry_fence",
        "owner":owner,"attempt_id":attempt,"plan_digest":op.plan().digest(),"endpoint":p["components"]["supervisor"],
        "cursor":0,"stdout_bytes":0,"stderr_bytes":0,"eof":true,
        "chain_sha256":raw_digest(&canonical(&json!([Value::Null,last]))?),"last_batch":last,
        "receipt_sha256":hash,"floor_sha256":raw_digest(&canonical(floor)?)});
    state.output_collections.insert(key,row);super::output_collection::validate_state(state)
}
/// One old native proof per authorized collection. The next call progresses the
/// next missing original; a failed proof keeps its reservation held.
pub(crate) fn missing(state:&DomainState,owner:&Value)->Result<Option<(Value,String)>> {
    let op=state.operation(owner)?;
    for a in op.attempts() {
        let id=&a.permit().value()["attempt_id"];
        if state.output_collections.contains_key(&super::output_collection::key(owner,id)?) {continue;}
        if let Some(p)=a.recovery().filter(|p|validate(&json!(p.proof_ref),"digest").is_ok()
            && proof(op,a,&json!(p.proof_ref)).is_ok()) {
            return Ok(Some((id.clone(),p.actor.clone())));
        }
    }
    Ok(None)
}
/// The only collection write allowed to change the operation is an atomic
/// retry authorization plus its matching empty-output evidence.
pub(crate) fn atomic_successor(parent:&DomainState,next:&DomainState,row:&Value)->Result<bool> {
    if row["evidence_kind"]!="retry_fence" {return Ok(false);}
    let old=parent.operation(&row["owner"])?;let new=next.operation(&row["owner"])?;
    let Some(a)=new.attempts().last() else{return Ok(false);};
    let Some(p)=a.recovery() else{return Ok(false);};
    if old.retry_actor().is_some() || a.permit().value()["attempt_id"]!=row["attempt_id"]
        || row["receipt_sha256"]!=p.proof_ref {return Ok(false);}
    let mut expected=old.clone();expected.retry_actor=Some(p.actor.clone());
    let Some(previous)=expected.attempts.last_mut() else{return Ok(false);};
    previous.recoveries.push(p.clone());
    let mut operations=parent.operations().clone();
    operations.insert(op_id(old)?.into(),expected);
    Ok(operations==*next.operations())
}
fn op_id(op:&Operation)->Result<&str> {op.plan().value()["owner"]["operation_id"].as_str().ok_or("collection_binding")}

#[cfg(test)]
#[path="retry_collection_tests.rs"]
pub(crate) mod tests;
