//! Retention is decided once for both native execution owners.
use super::Durable;
use crate::{broker::Broker, local::Command, physical_client::PhysicalClient, plan::HostAuthority,
    store::{DomainState, DomainStore}};
use climax_contracts::Result;
use serde_json::Value;
use std::{collections::BTreeMap,time::Duration};

const HOUR_MS: i64 = 3_600_000;
use crate::execution_diagnostic::{MAX_RESULTS,MAX_BYTES,entry_bytes};

fn due(outcome:&str, delivered:bool, first_time:i64, now:i64)->bool {
    let maximum=match outcome { "success" | "outcome_unknown" => HOUR_MS, _ => 24*HOUR_MS };
    delivered || now.checked_sub(first_time).is_some_and(|age| age >= maximum)
}

fn evict_budget(mut retained:Vec<(i64,&Value,usize)>,mut bytes:usize,pinned:usize,expire:&mut Vec<Value>) {
    retained.sort_by(|left,right| left.0.cmp(&right.0).then_with(||
        left.1["operation_id"].as_str().cmp(&right.1["operation_id"].as_str())));
    let mut count=retained.len()+pinned;
    for (_,owner,size) in retained {
        if count<=MAX_RESULTS && bytes<=MAX_BYTES {break;}
        count-=1;
        bytes-=size;
        expire.push(owner.clone());
    }
}

// Owners selected here may lose their physical streams. Only owners without
// an outstanding Home obligation can also retire the broker verdict.
pub(crate) fn expired(state:&DomainState, now:i64, physical_bytes:&BTreeMap<String,usize>)->Result<Vec<Value>> {
    let mut retained=Vec::new();
    let mut expire=Vec::new();
    let mut bytes=0usize;
    let mut pinned=0usize;
    for (id,operation) in state.operations() {
        let plan=operation.plan().value();
        if !operation.result_disposable() {continue;}
        let started=plan["created_ms"].as_i64().ok_or("retention_binding")?;
        let owner=&plan["owner"];
        let delivered=state.output_collections.values().any(|row|row["owner"]==*owner && row["acknowledged"]==true);
        // The background observer inserts this entry only after the physical
        // owner has supplied its floor and original Book retirement succeeded.
        // A TTL or a tight output budget cannot complete a failed handoff.
        let measured=physical_bytes.get(id).copied();
        // Physical retirement releases space in the Book. It does not prove
        // that Home received and durably committed this exact settlement.
        let pending=state.home_pending(operation);
        if pending {
            // Keep the native proof under its normal admission reservation.
            // Only the supervisor payload participates in stream eviction.
            if let Some(size)=measured.filter(|size|*size>0)
                && crate::native_inspection::settlement_verdict(operation)?["state"]=="quiescent"
            {
                if due(operation.outcome(),delivered,started,now) {
                    expire.push(owner.clone());
                } else {
                    bytes=bytes.checked_add(size).ok_or("bounds_exceeded")?;
                    retained.push((started,owner,size));
                }
            }
            continue;
        }
        if measured.is_some() && due(operation.outcome(),delivered,started,now) {
            expire.push(owner.clone());
        } else {
            let broker_bytes=crate::sqlite::execution_result_bytes(state,operation)?;
            let native_bytes=measured.unwrap_or_else(||{
                // Startup can see a closed Broker row before its native owner
                // has been inspected. Until then charge the known output.
                operation.attempts().iter().filter_map(|attempt|attempt.receipt()).map(|receipt| {
                    ["stdout","stderr"].iter().map(|stream|
                        receipt.value()[*stream]["retained_bytes"].as_u64().unwrap_or(0) as usize * 2)
                        .sum::<usize>()
                }).sum()
            });
            let size=broker_bytes.checked_add(native_bytes).ok_or("bounds_exceeded")?;
            bytes=bytes.checked_add(size).ok_or("bounds_exceeded")?;
            if measured.is_some() {retained.push((started,owner,size));} else {pinned+=1;}
        }
    }
    for (id,diagnostic) in &state.diagnostics {
        if state.operations().contains_key(id) {continue;}
        let time=diagnostic["created_ms"].as_i64().ok_or("retention_binding")?;
        let outcome=diagnostic["outcome"].as_str().ok_or("retention_binding")?;
        let owner=&diagnostic["owner"];
        if due(outcome,false,time,now) {
            expire.push(owner.clone());
        } else {
            let size=entry_bytes(id,diagnostic)?;
            bytes=bytes.checked_add(size).ok_or("bounds_exceeded")?;
            retained.push((time,owner,size));
        }
    }
    evict_budget(retained,bytes,pinned,&mut expire);
    Ok(expire)
}

// Only touching the helper channel must wait. Charge all original results
// when calculating expiry, and keep the independent supervisor moving.
pub(super) fn route_ready(plan:&Value,helper_ready:bool)->bool {
    helper_ready || plan["components"]["helper"].is_null()
}

/// Poll real native status even when no caller collects a result. The signed
/// original receipt goes through the usual settlement path before expiry can
/// release ownership. Polls never dispatch an operation.
pub(super) async fn observe_completion(
    broker:&mut Broker<Durable>, native:&mut PhysicalClient, authority:&impl HostAuthority,
    physical_bytes:&mut BTreeMap<String,usize>, cursor:&mut usize, helper_ready:bool,
)->climax_ipc::Result<()> {
    let state=broker.store().snapshot()?;
    physical_bytes.retain(|id,_|state.operations().contains_key(id));
    let waiting=state.operations().iter().filter(|(id,operation)|!physical_bytes.contains_key(*id)
        && route_ready(operation.plan().value(),helper_ready)
        && (!operation.attempts().is_empty() || operation.result_disposable())).collect::<Vec<_>>();
    if waiting.is_empty(){return Ok(());}
    let (id,operation)=waiting[*cursor % waiting.len()];
    *cursor=cursor.wrapping_add(1);
    let owner=&operation.plan().value()["owner"];
    if !operation.result_disposable() {
        let Some(attempt)=operation.attempts().last() else {return Ok(());};
        let attempt=attempt.permit().value()["attempt_id"].as_str().ok_or("retention_binding")?;
        let command=Command{action:"status",attempt,request_id:"retained-result-status",nonce:None,
            actor:None,cursor:0,stdin:&[],pretty:false};
        if operation.plan().value()["components"]["helper"].is_null() {
            let _=tokio::time::timeout(Duration::from_millis(250),native.control(broker,owner,command,authority)).await;
        } else {
            let _=native.control(broker,owner,command,authority).await;
        }
    }
    let current=broker.store().snapshot()?;
    let operation=current.operation(owner)?;
    if operation.result_disposable()
        && let Ok((bytes,floor))=native.result_bytes(operation).await
        && broker.store().release_result_reservation(owner,&floor).is_ok()
    {
        physical_bytes.insert(id.clone(),bytes);
    }
    Ok(())
}

fn compactable(state: &DomainState, op: &crate::store::Operation) -> bool {
    // A failure diagnostic cannot prove termination or non-start. Keep
    // cancellation evidence within the same TTL and pressure budget. Finish
    // an older already-published handoff: its physical history may be gone.
    op.result_disposable() && !state.home_pending(op) && op.outcome() != "success"
        && (state.diagnostic(&op.plan().value()["owner"]).is_some()
            || (!op.cancel_requested() && op.outcome() != "cancelled_not_started"
                && !op.settlement().is_some_and(|s| s.value()["facts"]["cancel"] == "confirmed")))
}

/// Preserve a minimal diagnostic before deleting the original native
/// history. An interrupted transfer resumes from the same staged projection.
pub(super) async fn compact_diagnostic(
    broker:&mut Broker<Durable>, native:&mut PhysicalClient, measured:&BTreeMap<String,usize>,
    now:i64, expired:&[Value], helper_ready:bool,
)->climax_ipc::Result<()> {
    let current=broker.store().snapshot()?;
    let candidate=current.operations().iter().find(|(id,op)| measured.contains_key(*id)
        && route_ready(op.plan().value(),helper_ready)
        && compactable(&current, op)
        && !expired.contains(&op.plan().value()["owner"])
        && op.plan().value()["created_ms"].as_i64().is_some_and(|created| !due(op.outcome(),false,created,now)));
    let Some((id,op))=candidate else {return Ok(());};
    let owner=&op.plan().value()["owner"];
    if current.diagnostic(owner).is_none() {
        let Ok(output)=native.retained_output(op).await else {return Ok(());};
        let Ok(diagnostic)=crate::execution_diagnostic::project(op,output) else {return Ok(());};
        match broker.store_mut().update_retained_results(|state| {
            state.diagnostics.insert(id.clone(),diagnostic);
            Ok(())
        }) {
            Ok(())=>(),
            Err("capacity_refused" | "retention_budget")=>return Ok(()),
            Err(error)=>return Err(error.into()),
        }
    }
    if let Ok(physical)=native.retire_completed(op).await {
        match broker.store_mut().discard_closed_result(owner,&physical) {
            Ok(()) | Err("capacity_retirement_uncertain" | "capacity_refused")=>(),
            Err(error)=>return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn managed_home_proof_survives_ttl_pressure_and_only_exact_release_retires_it() {
        use crate::{decisions, store::{DomainStore, MemoryStore}, online::verify_home_release};
        use climax_contracts::{canonical::{hex,raw_digest},native as n,wire};
        // Projection fixture only. Authority authentication is tested independently.
        let vectors:Value=serde_json::from_str(include_str!("../../../tests/conformance/climax/native-observations.json")).unwrap();
        let mut case=vectors["cases"].as_array().unwrap().iter().find(|c|c["name"]=="prestart").unwrap().clone();
        let mut base=vectors["base"].clone();
        let call="a".repeat(64);
        let secret="c".repeat(48);
        let commitment=raw_digest(format!(r#""{secret}""#).as_bytes());
        let tag=raw_digest(format!("pih-{call}.{commitment}").as_bytes());
        base["public-request"]["retry"]["key"]=json!(format!("g-{}.mh1-{}","b".repeat(64),&tag[..48]));
        base["plan"]["retry"]=base["public-request"]["retry"].clone();
        let fingerprint=n::digest_v2("request",&base["public-request"]).unwrap();
        base["plan"]["request_fingerprint"]=json!(fingerprint);
        base["plan"]["authority"]["evidence_id"]=json!("home-call-test");
        base["t0"]["request_fingerprint"]=json!(fingerprint);
        let slot=decisions::retry_slot(&base["plan"]["retry"]).unwrap();
        base["t0"]["retry_slot"]=json!(slot);
        let digest=n::digest_v2("plan",&base["plan"]).unwrap();
        base["t0"]["plan_digest"]=json!(digest);
        case["prestart"]["plan_digest"]=json!(digest);
        case["settlement"]["plan_digest"]=json!(digest);
        case["settlement"]["prestart_evidence_digest"]=json!(wire::digest("prestart",&case["prestart"]).unwrap());
        let op=crate::native_inspection::tests::operation(&base,&case);
        let owner=base["plan"]["owner"].clone();
        let verdict=crate::native_inspection::settlement_verdict(&op).unwrap();
        assert_eq!(verdict["state"],"quiescent");
        let ack=format!("{}{}",n::HOME_RELEASE,digest);
        let evidence=json!({"id":ack,"actor":base["plan"]["authority"]["actor"]});
        let q=json!({"owner":owner,"action":"status","cursor":0,"auth_evidence_ref":format!("pih-{call}.{secret}"),
            "request_id":format!("{}{}",n::HOME_RELEASE,verdict["settlement_digest"].as_str().unwrap())});
        assert!(n::home_release(&q));
        verify_home_release(&op,&evidence,&q).unwrap();
        for early in [format!("pih-{call}"),format!("pih-{call}.{commitment}"),
            format!("pih-{call}.{}", &commitment[..48]),format!("pih-{call}.{}", "b".repeat(48))] {
            let mut changed=q.clone();
            changed["auth_evidence_ref"]=json!(early);
            assert!(verify_home_release(&op,&evidence,&changed).is_err());
        }
        for key in ["auth_evidence_ref","request_id","owner"] {
            let mut changed=q.clone();changed[key]=json!("0".repeat(64));
            assert!(verify_home_release(&op,&evidence,&changed).is_err());
        }
        let mut other=evidence.clone();other["actor"]["application"]["id"]=json!("other");
        assert!(verify_home_release(&op,&other,&q).is_err());
        let component=wire::record(base["plan"]["components"]["broker"].clone(),"component").unwrap();
        let mut state=MemoryStore::new(component,vec![],true).unwrap().snapshot().unwrap();
        state.native_policy=Some(json!({"evidence_owners":{"home-call-test":owner},"results":{}}));
        let claim=wire::record(json!({"schema":"climax.retry-claim/2","kind":"local_owner",
            "retry":base["plan"]["retry"],"slot_digest":slot,"request_fingerprint":fingerprint,
            "original_request_hex":hex(op.plan().request().original_bytes()),"comparison":"exact_bytes",
            "legacy_digest_domain":null,"owner":owner,"source_route_generation":owner["broker_generation"],
            "source":null,"terminal_projection":null,"runnable":false}),"retry-claim").unwrap();
        state.claims.insert(slot,claim);
        let id=owner["operation_id"].as_str().unwrap().to_owned();
        state.operations.insert(id.clone(),op);
        let measured=BTreeMap::from([(id.clone(),MAX_BYTES+1)]);
        assert_eq!(expired(&state,i64::MAX,&measured).unwrap(),[owner.clone()]);
        assert_eq!(expired(&state,0,&measured).unwrap(),[owner.clone()]);
        let retired=BTreeMap::from([(id,0)]);
        assert!(expired(&state,i64::MAX,&retired).unwrap().is_empty());
        assert_eq!(state.discard_result(&owner),Err("retention_active"));
        state.native_policy.as_mut().unwrap()["evidence_owners"][&ack]=json!({"operation_id":"foreign"});
        assert!(expired(&state,0,&retired).unwrap().is_empty());
        state.native_policy.as_mut().unwrap()["evidence_owners"][&ack]=owner.clone();
        assert_eq!(expired(&state,i64::MAX,&retired).unwrap(),[owner]);
    }

    #[test]
    fn active_helper_defers_only_its_own_route_and_ordinary_slot_still_renews() {
        use crate::store::MemoryStore;
        use climax_contracts::wire;
        let vectors:Value=serde_json::from_str(include_str!(
            "../../../tests/conformance/climax/native-observations.json")).unwrap();
        let case=vectors["cases"].as_array().unwrap().iter().find(|c|c["name"]=="exit-nonzero").unwrap();
        let base=case.get("base").unwrap_or(&vectors["base"]);
        let done=crate::native_inspection::tests::operation(base,case);
        let mut helper=done.plan().value().clone();
        helper["components"]["helper"]=json!({"ref":"active-helper"});
        assert!(!route_ready(&helper,false));
        assert!(route_ready(&helper,true));
        let component=wire::record(base["plan"]["components"]["broker"].clone(),"component").unwrap();
        let mut state=MemoryStore::new(component,vec![],true).unwrap().snapshot().unwrap();
        let mut pending=done.clone();
        pending.settlement=None;
        pending.attempts.last_mut().unwrap().settlement=None;
        let id=pending.plan().value()["owner"]["operation_id"].as_str().unwrap().to_owned();
        state.operations.insert(id.clone(),pending);
        assert_eq!(state.require_physical_slot(done.plan(),None),Err("physical_owner_busy".into()));
        assert!(route_ready(state.operations()[&id].plan().value(),false));
        state.operations.insert(id,done.clone());
        state.require_physical_slot(done.plan(),None).unwrap();
        assert!(compactable(&state,&done) && route_ready(done.plan().value(),false));
    }

    #[test]
    fn cancellation_proof_survives_first_collection_but_still_expires() {
        use crate::store::MemoryStore;
        use climax_contracts::wire;
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../tests/conformance/climax/native-observations.json")).unwrap();
        let base = &vectors["base"];
        let component = wire::record(base["plan"]["components"]["broker"].clone(),"component").unwrap();
        let mut state = MemoryStore::new(component,vec![],true).unwrap().snapshot().unwrap();
        for name in ["exit-nonzero", "unconsumed-cancellation"] {
            let case = vectors["cases"].as_array().unwrap().iter().find(|c| c["name"] == name).unwrap();
            let mut op = crate::native_inspection::tests::operation(case.get("base").unwrap_or(base),case);
            assert!(op.result_disposable());
            assert_eq!(compactable(&state, &op), name == "exit-nonzero");
            op.cancel_requested = true;
            assert!(!compactable(&state, &op));
            let owner = op.plan().value()["owner"].clone();
            let id = owner["operation_id"].as_str().unwrap().to_owned();
            state.operations.insert(id.clone(), op);
            let measured = BTreeMap::from([(id.clone(), 1)]);
            assert_eq!(expired(&state, i64::MAX, &measured).unwrap(), [owner]);
            state.operations.remove(&id);
        }
    }

    #[test]
    fn retention_ttl_requires_delivery_or_expiry_and_handles_clock_rollback() {
        assert!(due("success",true,10,11));
        assert!(!due("success",false,10,10+HOUR_MS-1));
        assert!(due("success",false,10,10+HOUR_MS));
        assert!(due("outcome_unknown",false,10,10+HOUR_MS));
        assert!(!due("failure",false,10,10+24*HOUR_MS-1));
        assert!(due("failure",false,10,10+24*HOUR_MS));
        assert!(!due("failure",false,10,9));
        assert!(!due("success",false,i64::MIN,i64::MAX));
        assert!(due("success",true,10,9));
    }

    #[test]
    fn retention_budget_evicts_oldest_for_both_entries_and_bytes() {
        let owners=(0..=MAX_RESULTS).map(|id|json!({"operation_id":format!("op-{id:03}")})).collect::<Vec<_>>();
        let rows=owners.iter().enumerate().rev().map(|(age,owner)|(age as i64,owner,1)).collect();
        let mut expire=Vec::new();
        evict_budget(rows,owners.len(),0,&mut expire);
        assert_eq!(expire,[owners[0].clone()]);
        expire.clear();
        let half=MAX_BYTES/2;
        let rows=vec![(3,&owners[3],half),(1,&owners[1],half),(2,&owners[2],half)];
        evict_budget(rows,3*half,0,&mut expire);
        assert_eq!(expire,[owners[1].clone()]);
    }
}
