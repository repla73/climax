//! Native /2 observations from one authenticated, current operation snapshot.
//! No new state, authority, signature, or physical-settlement predicate.
use crate::{decisions::{self as d, require}, store::Operation};
use climax_contracts::{Result, native as n, canonical::{digest, unhex}, schema::Record};
use serde_json::{Value, json};

fn target(op: &Operation) -> Value {
    let i = &op.plan().value()["identity"];
    json!({"host_ref":i["host_ref"],"host_generation":i["host_generation"],
        "broker_ref":i["broker"]["ref"],"broker_generation":i["broker"]["generation"]})
}
fn native(op: &Operation) -> Result<()> {
    n::validate(op.plan().value(), "plan")?;
    n::validate(op.t0().value(), "t0")?;
    d::bind_t0(op.t0().value(), op.plan().value())
}
fn decision(op: &Operation, a: &crate::store::Attempt, t2: &Record) -> Result<&'static str> {
    d::settle_decision(op.t0().value(), Some(a.permit().value()),
        a.consumption().map(Record::value), a.receipt().map(Record::value),
        t2.value(), op.plan().value(), None)
}

/// All retained attempts must have valid, physically quiescent settlements.
/// The result is an observation on the protected path, never a bearer proof.
pub fn settlement_verdict(op: &Operation) -> Result<Value> {
    native(op)?;
    let current = op.attempts().last();
    let settlement = op.settlement();
    let receipt = current.and_then(|a| a.receipt());
    let prestart = if current.is_none() { op.prestart() } else { None };
    let mut basis = None;
    if let Some(t2) = settlement {
        let clean = t2.value()["terminal"] == true
            && t2.value()["outcome"] != "outcome_unknown"
            && t2.value()["facts"]["cleanup"] == "proven"
            && t2.value()["facts"]["residue"] == "none";
        if clean {
            if let Some(a) = current {
                let all = op.attempts().iter().all(|a| a.settlement().is_some_and(|s|
                    decision(op,a,s).is_ok() && a.update_quiescent()));
                // The all-attempt check already validated this exact settlement.
                if all && a.settlement() == Some(t2)
                    && t2.value()["attempt_id"] == a.permit().value()["attempt_id"]
                    && let Some(receipt) = receipt
                {
                    if a.consumption().is_some() { basis = Some("receipt"); }
                    else if t2.value()["outcome"] == "cancelled_not_started"
                        && d::unconsumed_cancellation(receipt.value()).is_ok() {
                        basis = Some("unconsumed_cancellation");
                    }
                }
            } else if let Some(e) = prestart {
                if d::settle_decision(op.t0().value(),None,None,None,t2.value(),
                    op.plan().value(),Some(e.value())).is_ok() { basis = Some("prestart"); }
            }
        }
    }
    Ok(json!({"schema":"climax.native-settlement-verdict/1","owner":op.plan().value()["owner"],
        "target":target(op),"plan_digest":op.plan().digest(),
        "attempt_id":current.map(|a|a.permit().value()["attempt_id"].clone()),
        "settlement_digest":settlement.map(|r|n::digest_v2("settlement",r.value())).transpose()?,
        "receipt_digest":receipt.map(|r|n::digest_v2("receipt",r.value())).transpose()?,
        "prestart_evidence_digest":prestart.map(|r|n::digest_v2("prestart",r.value())).transpose()?,
        "checked_attempts":op.attempts().len(),"state":if basis.is_some(){"quiescent"}else{"not_proven"},"basis":basis}))
}

fn approval(op: &Operation) -> Result<Value> {
    let p = op.plan().value(); let a = &p["authority"];
    if a["entitlement"]["approval"] == "standing" {
        return Ok(json!({"status":"not_required","entitlement_id":a["entitlement"]["id"],"approval_evidence_ref":null}));
    }
    require(a["entitlement"]["approval"] == "exact_plan" && !a["approval_evidence_ref"].is_null(), "authority_denied")?;
    // Original admitted evidence only. Its signature was verified at admission;
    // recheck the exact plan/request binding, never current user assertions.
    let signed = op.plan().online_evidence().ok_or("authority_denied")?;
    require(signed.value()["kind"] == "online-authorization", "authority_denied")?;
    let evidence = n::Record::decode(&unhex(signed.value()["payload_hex"].as_str().ok_or("schema_invalid")?)?, "online-authorization", true)?;
    let request = n::Record::decode(op.plan().request().original_bytes(),"public-request",true)?;
    let plan = n::Record::decode(op.plan().record().original_bytes(),"plan",true)?;
    n::bind_online(&evidence,&request,&plan)?;
    require(evidence.value()["binding"]["kind"] == "plan"
        && evidence.value()["id"] == a["approval_evidence_ref"], "authority_denied")?;
    Ok(json!({"status":"satisfied","entitlement_id":a["entitlement"]["id"],"approval_evidence_ref":a["approval_evidence_ref"]}))
}

/// `physical` is the authenticated supervisor result returned by one collect.
/// Both inspection and verdict use this same post-collection Operation.
pub fn observation(op: &Operation, request: &Value, physical: Option<&Value>) -> Result<Value> {
    native(op)?; n::validate(request,"ingress-control")?;
    require(request["owner"] == op.plan().value()["owner"],"foreign_owner")?;
    let collect = request["action"] == "collect";
    require(collect || request["action"] == "status", "unsupported_action")?;
    let selected = op.attempts().last();
    let mut output = Value::Null; let mut output_digest = Value::Null;
    if collect {
        if let Some(a) = selected {
            let response = &physical.ok_or("binding_mismatch")?["response"];
            n::validate(response,"supervisor-response")?;
            require(response["action"] == "collect" && response["disposition"] == "collected"
                && response["owner"] == request["owner"] && response["request_id"] == request["request_id"]
                && response["attempt_id"] == a.permit().value()["attempt_id"]
                && response["plan_digest"] == op.plan().digest()
                && response["cursor"] == request["cursor"], "binding_mismatch")?;
            output = response["output"].clone();
            climax_contracts::schema::validate(&output,"output-batch")?;
            output_digest = json!(digest("output",&output)?);
            require(response["output_digest"] == output_digest && output["cursor"] == request["cursor"], "binding_mismatch")?;
            let stdout=unhex(output["stdout_hex"].as_str().ok_or("schema_invalid")?)?;
            let stderr=unhex(output["stderr_hex"].as_str().ok_or("schema_invalid")?)?;
            require(stdout.len()<=8192 && stderr.len()<=8192,"bounds_exceeded")?;
            let nonempty=!stdout.is_empty() || !stderr.is_empty();
            let cursor=output["cursor"].as_u64().ok_or("schema_invalid")?;
            require(output["next_cursor"]==json!(cursor+u64::from(nonempty)) && (nonempty || output["eof"]==true),"binding_mismatch")?;
            let receipt=a.receipt();
            require(response["receipt_digest"]==receipt.map(|r|n::digest_v2("receipt",r.value())).transpose()?.map(Value::String).unwrap_or(Value::Null),"binding_mismatch")?;
            if output["eof"]==true {require(receipt.is_some_and(|r|r.value()["facts"]["output"]=="proven"),"binding_mismatch")?;}
        } else { require(physical.is_none() && request["cursor"]==0,"binding_mismatch")?; }
    } else { require(physical.is_none(),"binding_mismatch")?; }
    let t2=op.settlement().map(Record::value);
    let state=if op.terminal(){"terminal"}else if op.outcome()=="outcome_unknown"{"outcome_unknown"}
        else if selected.is_some(){"possible_start"}else{"reserved"};
    let projection=json!({"schema":"climax.projection/2","owner":request["owner"],
        "sequence":t2.map(|t|t["sequence"].clone()).unwrap_or_else(||op.t0().value()["sequence"].clone()),
        "state":state,"settlement_digest":t2.map(|t|n::digest_v2("settlement",t)).transpose()?,"authoritative":false});
    let inspection=json!({"schema":"climax.control-inspection-result/2","view":if collect{"collection"}else{"summary"},
        "owner":request["owner"],"target":target(op),"projection":projection,"plan_digest":op.plan().digest(),
        "invocation_digest":op.plan().value()["invocation_digest"],"approval":approval(op)?,"t0":op.t0().value(),
        "attempt_id":selected.map(|a|a.permit().value()["attempt_id"].clone()),"t1":selected.map(|a|a.permit().value()),
        "consumption":selected.and_then(|a|a.consumption()).map(Record::value),
        "receipt":selected.and_then(|a|a.receipt()).map(Record::value),
        "prestart":if selected.is_none(){op.prestart().map(Record::value)}else{None},"settlement":t2,
        "output":output,"output_digest":output_digest,"authoritative":false});
    n::validate(&inspection,"control-inspection-result")?;
    Ok(json!({"schema":"climax.native-inspection-observation/1","request_id":request["request_id"],
        "action":request["action"],"inspection":inspection,"settlement":settlement_verdict(op)?}))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{plan::ResolvedPlan,store::Attempt};
    use climax_contracts::wire;
    fn vectors()->Value {serde_json::from_str(include_str!("../../../tests/conformance/climax/native-observations.json")).unwrap()}
    pub(crate) fn operation(base:&Value,case:&Value)->Operation {
        let optional=|v:&Value,def:&str|if v.is_null(){None}else{Some(wire::record(v.clone(),def).unwrap())};
        Operation {plan:ResolvedPlan::restore_online(wire::record(base["plan"].clone(),"plan").unwrap(),
            wire::record(base["public-request"].clone(),"public-request").unwrap(),
            n::Record::from_value(base["signed-evidence"].clone(),"signed-evidence").unwrap()).unwrap(),
            t0:wire::record(base["t0"].clone(),"t0").unwrap(),
            attempts:case["attempts"].as_array().unwrap().iter().map(|a|Attempt {
                permit:wire::record(a["permit"].clone(),"t1").unwrap(),consumption:optional(&a["consumption"],"consumption"),
                receipt:optional(&a["receipt"],"receipt"),settlement:optional(&a["settlement"],"t2"),recoveries:vec![]}).collect(),
            prestart:optional(&case["prestart"],"prestart-evidence"),settlement:optional(&case["settlement"],"t2"),
            cancel_requested:false,retry_actor:None}
    }
    #[test]
    fn shared_vectors_project_same_snapshot_and_require_every_retained_attempt() {
        let v=vectors();let base=&v["base"];
        for case in v["cases"].as_array().unwrap() {
            let base=case.get("base").unwrap_or(base);
            let op=operation(base,case);let before=op.clone();
            if case["observation"]["settlement"]["state"]=="quiescent" {
                for a in op.attempts() {
                    assert!(decision(&op,a,a.settlement().unwrap()).is_ok(),
                        "positive fixture must satisfy native settlement bindings: {}",case["name"]);
                }
            }
            assert_eq!(settlement_verdict(&op).unwrap(),case["observation"]["settlement"],"{}",case["name"]);
            let mut request=base["request"].clone();request["request_id"]=case["observation"]["request_id"].clone();
            assert_eq!(observation(&op,&request,None).unwrap(),case["observation"],"{}",case["name"]);
            assert_eq!(op,before,"projection cannot mutate operation");
        }
    }
    #[test]
    fn mismatched_permit_authority_evidence_cannot_prove_settlement() {
        let v=vectors();
        for field in ["authority_evidence_digest","lease_derivation_digest"] {
            let mut op=operation(&v["base"],&v["cases"][0]);
            let a=&mut op.attempts[0];
            let mut permit=a.permit.value().clone();permit[field]=json!("0".repeat(64));
            a.permit=wire::record(permit,"t1").unwrap();
            // Rebind downstream digests so only the T0/T1 evidence link is wrong.
            let mut consumption=a.consumption.as_ref().unwrap().value().clone();
            consumption["permit_digest"]=json!(n::digest_v2("permit",a.permit.value()).unwrap());
            a.consumption=Some(wire::record(consumption,"consumption").unwrap());
            let mut receipt=a.receipt.as_ref().unwrap().value().clone();
            receipt["consumption_digest"]=json!(n::digest_v2("consumption",a.consumption.as_ref().unwrap().value()).unwrap());
            a.receipt=Some(wire::record(receipt,"receipt").unwrap());
            let mut settlement=a.settlement.as_ref().unwrap().value().clone();
            settlement["receipt_digest"]=json!(n::digest_v2("receipt",a.receipt.as_ref().unwrap().value()).unwrap());
            a.settlement=Some(wire::record(settlement,"t2").unwrap());
            op.settlement=a.settlement.clone();
            let a=&op.attempts[0];
            assert!(a.update_quiescent(),"clean facts alone are insufficient");
            assert_eq!(decision(&op,a,a.settlement().unwrap()),Err("binding_mismatch"));
            let verdict=settlement_verdict(&op).unwrap();
            assert_eq!(verdict["state"],"not_proven");assert!(verdict["basis"].is_null());
        }
    }
    #[test]
    fn exact_plan_approval_requires_the_original_matching_evidence() {
        let v=vectors();let case=v["cases"].as_array().unwrap().iter().find(|c|c["name"]=="exact-plan").unwrap();
        let base=&case["base"];let op=operation(base,case);
        assert_eq!(approval(&op).unwrap()["status"],"satisfied");
        let mut changed=base.clone();
        let mut evidence:Value=serde_json::from_slice(&unhex(changed["signed-evidence"]["payload_hex"].as_str().unwrap()).unwrap()).unwrap();
        evidence["binding"]["plan_digest"]=json!("0".repeat(64));
        changed["signed-evidence"]["payload_hex"]=json!(climax_contracts::canonical::hex(&climax_contracts::canonical::canonical(&evidence).unwrap()));
        let wrong=operation(&changed,case);assert!(approval(&wrong).is_err());
    }
    #[test]
    fn collection_binds_fresh_attempt_cursor_receipt_and_does_not_invent_output() {
        let v=vectors();
        for case in v["cases"].as_array().unwrap().iter().filter(|c|c["name"]=="consumed"||c["name"]=="exact-plan") {
            let base=case.get("base").unwrap_or(&v["base"]);let op=operation(base,case);
            let mut request=base["request"].clone();request["action"]=json!("collect");
            request["request_id"]=json!(format!("collect-{}",case["name"].as_str().unwrap()));
            let physical=json!({"response":base["physical"]});
            n::validate(&physical["response"],"supervisor-response").expect("physical fixture must satisfy the frozen supervisor schema");
            assert_eq!(physical["response"]["terminal"],false,"physical replies never assert terminal authority");
            let result=observation(&op,&request,Some(&physical)).unwrap();
            assert_eq!(result["inspection"]["output"],physical["response"]["output"]);
            assert_eq!(result["settlement"],case["observation"]["settlement"]);
            assert_eq!(result["inspection"]["projection"]["state"],"terminal","completion comes from persisted broker settlement");
            let mut forged=physical.clone();forged["response"]["terminal"]=json!(true);
            assert_eq!(observation(&op,&request,Some(&forged)),Err("schema_invalid"));
            assert!(observation(&op,&request,None).is_err());
            for field in ["attempt_id","plan_digest","receipt_digest","request_id","cursor"] {
                let mut wrong=physical.clone();wrong["response"][field]=if field=="cursor"{json!(1)}else if field.ends_with("digest"){json!("0".repeat(64))}else{json!("wrong")};
                assert!(observation(&op,&request,Some(&wrong)).is_err(),"{field}");
            }
            let mut foreign=physical.clone();foreign["response"]["owner"]["operation_id"]=json!("another-operation");
            assert_eq!(observation(&op,&request,Some(&foreign)),Err("binding_mismatch"));
            request["action"]=json!("status");request["request_id"]=case["observation"]["request_id"].clone();
            assert!(observation(&op,&request,Some(&physical)).is_err(),"status never accepts physical collection");
            assert_eq!(observation(&op,&request,None).unwrap(),case["observation"]);
        }
    }
}
