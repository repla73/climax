//! Durable progress through the original native output cursor. This records
//! authenticated native observations before returning a collection response;
//! it is not an acknowledgement that a remote client received the bytes.
use crate::{broker::Broker,store::{DomainState,DomainStore,Operation},plan::{Control,HostAuthority},decisions::require};
use climax_contracts::{Result,canonical::{canonical,raw_digest,unhex},schema::validate,wire::digest};
use serde_json::{json,Value};
pub(crate) const CAPABILITY:&str=climax_helper::capacity::OUTPUT_COLLECTION_CAPABILITY;
pub(crate) fn key(owner:&Value,attempt:&Value)->Result<String> {Ok(raw_digest(&canonical(&json!([owner,attempt]))?))}
fn uint(v:&Value)->Result<u64> {v.as_u64().filter(|n|*n<=131_072).ok_or("collection_bounds")}
pub(crate) fn fields(v:&Value,names:&[&str])->Result<()> {
    require(v.as_object().is_some_and(|m|m.len()==names.len() && names.iter().all(|n|m.contains_key(*n))),"collection_binding")
}
fn endpoint(op:&Operation)->&Value {
    let c=&op.plan().value()["components"];if c["helper"].is_null(){&c["supervisor"]}else{&c["helper"]}
}
fn clean(value:&Value)->bool {
    value["terminal"]==true && value["outcome"]!="outcome_unknown"
        && value["facts"]["cleanup"]=="proven" && value["facts"]["residue"]=="none"
}
fn prestart_complete(op:&Operation)->bool {
    op.attempts().is_empty() && op.prestart().is_some_and(|p|p.value()["facts"]["start"]=="not_started"
        && p.value()["facts"]["output"]=="proven" && p.value()["facts"]["cleanup"]=="proven"
        && p.value()["facts"]["residue"]=="none")
        && op.settlement().is_some_and(|v|clean(v.value()))
}
pub(crate) fn validate_state(state:&DomainState)->Result<()> {
    require(state.output_collections.len()<=state.attempt_ids.len()+state.operations.len(),"collection_bounds")?;
    for (k,row) in &state.output_collections {
        let mut names=vec!["schema","evidence_kind","owner","attempt_id","plan_digest","endpoint","cursor","stdout_bytes","stderr_bytes",
            "eof","chain_sha256","last_batch","receipt_sha256","floor_sha256"];
        if row.get("acknowledged").is_some(){names.push("acknowledged");}
        fields(row,&names)?;
        let op=state.operation(&row["owner"])?;
        if row.get("acknowledged").is_some() {
            require(row["acknowledged"]==true && row["eof"]==true && row["evidence_kind"]=="receipt"
                && op.outcome()=="success" && op.attempts().last().is_some_and(|attempt|
                    attempt.permit().value()["attempt_id"]==row["attempt_id"]),"collection_acknowledgement")?;
        }
        require(row["schema"]=="climax.broker-output-collection/1"
            && *k==key(&row["owner"],&row["attempt_id"])?
            && row["plan_digest"]==op.plan().digest() && row["endpoint"]==*endpoint(op)
            && row["eof"].is_boolean(),"collection_binding")?;
        for field in ["chain_sha256","receipt_sha256","floor_sha256"] {validate(&row[field],"digest")?;}
        let last=&row["last_batch"];fields(last,&["cursor","next_cursor","stdout_bytes","stderr_bytes","eof","output_digest"])?;
        validate(&last["output_digest"],"digest")?;
        let before=uint(&last["cursor"])?;let after=uint(&last["next_cursor"])?;
        let nonempty=uint(&last["stdout_bytes"])?+uint(&last["stderr_bytes"])?>0;
        require(last["eof"].is_boolean() && after==before+u64::from(nonempty)
            && row["cursor"]==after && row["eof"]==last["eof"] && (nonempty||last["eof"]==true),
            "collection_binding")?;
        for stream in ["stdout","stderr"] {
            let field=format!("{stream}_bytes");
            require(uint(&row[&field])?<=uint(&op.plan().value()["bounds"]["limits"][&field])?
                && uint(&last[&field])?<=uint(&row[&field])?,"collection_bounds")?;
        }
        require(after<=uint(&row["stdout_bytes"])?+uint(&row["stderr_bytes"])?
            && (after>0 || row["eof"]==true),"collection_binding")?;
        if row["attempt_id"].is_null() {require(row["evidence_kind"]=="prestart" && prestart_complete(op) && after==0 && row["stdout_bytes"]==0 && row["stderr_bytes"]==0,"collection_prestart")?;}
        else {
            validate(&row["attempt_id"],"id")?;
            let attempt=op.attempts().iter().find(|a|a.permit().value()["attempt_id"]==row["attempt_id"]).ok_or("collection_attempt")?;
            if row["evidence_kind"]=="retry_fence" {
                crate::retry_collection::validate_row(op,attempt,row)?;continue;
            }
            require(row["evidence_kind"]=="receipt","collection_binding")?;
            let receipt=attempt.receipt().ok_or("collection_receipt")?.value();
            for stream in ["stdout","stderr"] {
                let collected=uint(&row[format!("{stream}_bytes")])?;
                let retained=uint(&receipt[stream]["retained_bytes"])?;
                require(collected<=retained && (row["eof"]!=true || collected==retained),"collection_output_incomplete")?;
            }
            if row["eof"]==true {require(receipt["facts"]["output"]=="proven","collection_eof")?;}
        }
    }
    Ok(())
}
pub(crate) fn successor(before:&DomainState,after:&DomainState)->Result<()> {
    for (key,old) in &before.output_collections {
        let new=after.output_collections.get(key).ok_or("collection_regression")?;
        if old==new {continue;}
        if old["eof"]==true && old.get("acknowledged").is_none() {
            let mut confirmed=old.clone();
            confirmed["acknowledged"]=json!(true);
            if &confirmed==new {continue;}
        }
        require(old["eof"]==false && new["last_batch"]["cursor"]==old["cursor"],"collection_regression")?;
        for field in ["schema","evidence_kind","owner","attempt_id","plan_digest","endpoint"] {
            require(old[field]==new[field],"collection_binding")?;
        }
        for stream in ["stdout_bytes","stderr_bytes"] {
            require(uint(&new[stream])?==uint(&old[stream])?.checked_add(uint(&new["last_batch"][stream])?).ok_or("collection_bounds")?,
                "collection_regression")?;
        }
        require(new["chain_sha256"]==raw_digest(&canonical(&json!([old["chain_sha256"],new["last_batch"]]))?),
            "collection_binding")?;
    }
    for (key,new) in &after.output_collections {
        if !before.output_collections.contains_key(key) {
            require(new.get("acknowledged").is_none() && new["last_batch"]["cursor"]==0
                && new["stdout_bytes"]==new["last_batch"]["stdout_bytes"]
                && new["stderr_bytes"]==new["last_batch"]["stderr_bytes"]
                && new["chain_sha256"]==raw_digest(&canonical(&json!([Value::Null,new["last_batch"]]))?),
                "collection_gap")?;
        }
    }
    Ok(())
}

/// A separate authenticated collection call acknowledges actual client
/// receipt. Serving the final cursor alone leaves this field absent.
pub(crate) fn confirm_delivery(state:&mut DomainState,request:&Value)->Result<()> {
    let Some(digest)=request.get("delivery_ack") else {return Ok(());};
    let owner=&request["owner"];
    let operation=state.operation(owner)?;
    require(request["action"]=="collect" && operation.outcome()=="success"
        && operation.plan().value()["identity"]["principal"]==request["actor"]
        && retirement_ready(state,operation)?,"collection_acknowledgement")?;
    let attempt=operation.attempts().last().ok_or("collection_acknowledgement")?;
    let key=key(owner,&attempt.permit().value()["attempt_id"])?;
    let row=state.output_collections.get_mut(&key).ok_or("collection_acknowledgement")?;
    require(row["eof"]==true && row["cursor"]==request["cursor"]
        && row["receipt_sha256"]==*digest,"collection_acknowledgement")?;
    row["acknowledged"]=json!(true);
    Ok(())
}
pub(crate) fn record(state:&mut DomainState,owner:&Value,attempt:&Value,output:&Value,
    receipt:&Value,floor:&Value)->Result<()> {
    let op=state.operation(owner)?;fields(output,&["cursor","next_cursor","stdout_hex","stderr_hex","eof"])?;
    let cursor=uint(&output["cursor"])?;let next=uint(&output["next_cursor"])?;
    let stdout=unhex(output["stdout_hex"].as_str().ok_or("collection_binding")?)?.len() as u64;
    let stderr=unhex(output["stderr_hex"].as_str().ok_or("collection_binding")?)?.len() as u64;
    require(next==cursor+u64::from(stdout+stderr>0) && output["eof"].is_boolean()
        && (stdout+stderr>0 || output["eof"]==true),"collection_binding")?;
    if attempt.is_null() {
        require(prestart_complete(op) && receipt==op.prestart().ok_or("collection_prestart")?.value()
            && cursor==0 && stdout+stderr==0 && output["eof"]==true,"collection_prestart")?;
    } else {
        let a=op.attempts().iter().find(|a|a.permit().value()["attempt_id"]==*attempt).ok_or("collection_attempt")?;
        require(a.receipt().is_some_and(|r|r.value()==receipt),"collection_receipt")?;
        if output["eof"]==true {require(receipt["facts"]["output"]=="proven","collection_eof")?;}
    }
    require(floor.is_object(),"collection_floor")?;
    let k=key(owner,attempt)?;
    let last=json!({"cursor":cursor,"next_cursor":next,"stdout_bytes":stdout,"stderr_bytes":stderr,
        "eof":output["eof"],"output_digest":digest("output",output)?});
    let old=state.output_collections.get(&k);
    if let Some(old)=old {
        if old["last_batch"]["cursor"]==cursor {
            require(old["last_batch"]==last,"collection_replay_conflict")?;return Ok(());
        }
        // Random access and replay remain available. Only a contiguous original
        // cursor walk can establish completion; a skipped batch earns no credit.
        if cursor!=uint(&old["cursor"])? {return Ok(());}
        if old["eof"]==true {
            require(stdout+stderr==0 && output["eof"]==true,"collection_eof_conflict")?;return Ok(());
        }
    } else if cursor!=0 {return Ok(());}
    let total=|field:&str,add:u64|->Result<u64>{
        old.map(|r|uint(&r[field])).transpose()?.unwrap_or(0).checked_add(add).ok_or("collection_bounds")
    };
    let row=json!({"schema":"climax.broker-output-collection/1","evidence_kind":if attempt.is_null(){"prestart"}else{"receipt"},"owner":owner,"attempt_id":attempt,
        "plan_digest":op.plan().digest(),"endpoint":endpoint(op),"cursor":next,
        "stdout_bytes":total("stdout_bytes",stdout)?,"stderr_bytes":total("stderr_bytes",stderr)?,
        "eof":output["eof"],"chain_sha256":raw_digest(&canonical(&json!([old.map(|v|&v["chain_sha256"]),last]))?),
        "last_batch":last,"receipt_sha256":raw_digest(&canonical(receipt)?),"floor_sha256":raw_digest(&canonical(floor)?)});
    state.output_collections.insert(k,row);validate_state(state)
}
impl<S:DomainStore> Broker<S> {
    /// Only authenticated native reply adapters may call this seam. The public
    /// request cannot supply a floor, receipt or an output-completion boolean.
    pub(crate) fn record_collection(&mut self,owner:&Value,attempt:&Value,output:&Value,
        receipt:&Value,floor:&Value,host:&impl HostAuthority)->Result<()> {
        let revision=self.store().snapshot()?.revision();
        self.store_mut().transaction(revision,|state| {
            host.authorize_control(state.operation(owner)?.plan(),Control::Reconcile)?;
            record(state,owner,attempt,output,receipt,floor)
        })?;
        self.store_mut().retire_completion(owner)
    }
    pub(crate) fn record_prestart_collection(&mut self,owner:&Value,host:&impl HostAuthority)->Result<()> {
        let state=self.store().snapshot()?;let op=state.operation(owner)?;
        if !prestart_complete(op) {return Ok(());}
        let receipt=op.prestart().ok_or("collection_prestart")?.value().clone();
        // The broker's already authenticated no-T1 fence and T2 bind the empty
        // streams. Empty output alone never creates this proof.
        let floor=json!({"broker_revision":state.revision(),"settlement":op.settlement().unwrap().value()});
        self.record_collection(owner,&Value::Null,&json!({"cursor":0,"next_cursor":0,
            "stdout_hex":"","stderr_hex":"","eof":true}),&receipt,&floor,host)
    }
}
// Both callers validate the complete collection map first. Keep this predicate
// shared by migration admission and capacity retirement: a physical terminal
// receipt alone does not establish durable collection of the original output.
fn retirement_ready(state:&DomainState,op:&Operation)->Result<bool> {
    let owner=&op.plan().value()["owner"];
    if !op.settlement().is_some_and(|s|clean(s.value())) {return Ok(false);}
    if op.attempts().is_empty() {
        if !prestart_complete(op) {return Ok(false);}
        return Ok(state.output_collections.get(&key(owner,&Value::Null)?)
            .is_some_and(|row|row["eof"]==true));
    }
    for (index,a) in op.attempts().iter().enumerate() {
        let Some(row)=state.output_collections.get(&key(owner,&a.permit().value()["attempt_id"])?) else{return Ok(false);};
        if row["evidence_kind"]=="retry_fence" {
            // validate_state checked the exact original absence proof. The
            // latest attempt must still settle with real native evidence.
            if index+1==op.attempts().len() {return Ok(false);}
        } else if !a.update_quiescent()
            || !a.receipt().is_some_and(|r|r.value()["facts"]["output"]=="proven")
            || row["eof"]!=true {return Ok(false);}
    }
    Ok(true)
}
/// Originals whose reserved completion capacity must survive migration.
/// Validate once and inspect borrowed records; do not clone a proof or the
/// retained state for each completed operation merely to count obligations.
pub(crate) fn completion_obligations(state:&DomainState)->Result<Vec<String>> {
    validate_state(state)?;
    let mut pending=vec![];
    for (id,op) in state.operations() {
        if !retirement_ready(state,op)? {pending.push(id.clone());}
    }
    Ok(pending)
}
/// Pure proof over the durable native observations and immutable T2 records.
pub(crate) fn retirement(state:&DomainState,owner:&Value)->Result<Option<Value>> {
    validate_state(state)?;
    let op=state.operation(owner)?;
    if !retirement_ready(state,op)? {return Ok(None);}
    let mut receipts=vec![];let mut cursors=vec![];
    if op.attempts().is_empty() {
        let row=state.output_collections.get(&key(owner,&Value::Null)?).ok_or("collection_binding")?;
        receipts.push(op.prestart().unwrap().value().clone());cursors.push(row.clone());
    } else {
        for a in op.attempts() {
            let row=state.output_collections.get(&key(owner,&a.permit().value()["attempt_id"])?).ok_or("collection_binding")?;
            if row["evidence_kind"]=="retry_fence" {
                // A prior unconsumed attempt has no fabricated receipt or T2.
                receipts.push(json!({"permit":a.permit().value(),"absence_proof":row["receipt_sha256"]}));
            } else {
                receipts.push(json!({"permit":a.permit().value(),"receipt":a.receipt().unwrap().value(),"settlement":a.settlement().unwrap().value()}));
            }
            cursors.push(row.clone());
        }
    }
    Ok(Some(json!({"receipts":receipts,"collections":cursors,"settlement":op.settlement().unwrap().value()})))
}
