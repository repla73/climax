//! Versioned internal disk codec, separate from the accepted M01 wire contracts.
//! Each Record keeps its original bytes and is decoded by the strict M03 parser.
use crate::{
    plan::{RecoveryProof, ResolvedPlan},
    store::{Attempt, DomainState, Operation},
};
use climax_contracts::{Result, schema::Record};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const MAX_IMAGE: usize = 16 * 1024 * 1024;
fn record(r: &Record) -> Value {
    json!([
        r.definition(),
        std::str::from_utf8(r.original_bytes()).expect("validated UTF-8")
    ])
}
fn optional(r: Option<&Record>) -> Value {
    r.map(record).unwrap_or(Value::Null)
}
fn proof(p: &RecoveryProof) -> Value {
    json!({"owner":p.owner,"plan_digest":p.plan_digest,"attempt_id":p.attempt_id,
        "actor":p.actor,"proof_ref":p.proof_ref,"query_contract":p.query_contract,
        "absent_predicate":p.absent_predicate})
}
fn operation(o: &Operation) -> Result<Value> {
    let mut value = json!({
        "plan":record(o.plan.record()),"request":record(o.plan.request()),"t0":record(&o.t0),
        "prestart":optional(o.prestart.as_ref()),"settlement":optional(o.settlement.as_ref()),
        "cancel_requested":o.cancel_requested,"retry_actor":o.retry_actor,
        "attempts":o.attempts.iter().map(|a| json!({"permit":record(&a.permit),
            "consumption":optional(a.consumption.as_ref()),"receipt":optional(a.receipt.as_ref()),
            "settlement":optional(a.settlement.as_ref()),
            "recoveries":a.recoveries.iter().map(proof).collect::<Vec<_>>()
        })).collect::<Vec<_>>()
    });
    if let Some(evidence) = o.plan.online_evidence() {
        value["online_evidence"] = json!(std::str::from_utf8(evidence.original_bytes()).map_err(|_| "quarantined")?);
    }
    if let Some(caller) = o.plan.offline_caller() {
        value["offline_caller"] = json!(std::str::from_utf8(caller.original_bytes()).map_err(|_| "quarantined")?);
    }
    Ok(value)
}

pub(crate) fn result_bytes(state:&DomainState, op:&Operation) -> Result<usize> {
    let owner=&op.plan().value()["owner"];
    let slot=op.t0.value()["retry_slot"].as_str().ok_or("retention_binding")?;
    let mut bytes=0usize;
    let mut add=|value:&Value|->Result<()> {
        bytes=bytes.checked_add(serde_json::to_vec(value).map_err(|_|"quarantined")?.len()+1)
            .ok_or("bounds_exceeded")?;
        Ok(())
    };
    add(&json!([owner["operation_id"],operation(op)?]))?;
    add(&json!([slot,record(state.claims.get(slot).ok_or("retention_binding")?)]))?;
    for (alias,_) in state.retry_aliases.iter().filter(|(_, current)| current.as_str()==slot) {
        add(&json!([alias,slot]))?;
    }
    for (key,row) in state.output_collections.iter().filter(|(_, row)|row["owner"]==*owner) {
        add(&json!([key,row]))?;
    }
    for attempt in op.attempts() {
        let permit=attempt.permit().value();
        add(&permit["attempt_id"])?;
        add(&permit["nonce"])?;
    }
    if let Some(policy)=state.native_policy() {
        for (key,value) in policy["evidence_owners"].as_object().ok_or("retention_binding")? {
            if value==owner {add(&json!([key,value]))?;}
        }
        for (key,value) in policy["results"].as_object().ok_or("retention_binding")? {
            if value["result"]["owner"]==*owner {add(&json!([key,value]))?;}
        }
    }
    Ok(bytes)
}

fn encode_kind(s: &DomainState, codec: u64) -> Result<Vec<u8>> {
    let operations = s.operations.iter().map(|(id, op)| Ok((id,operation(op)?)))
        .collect::<Result<BTreeMap<_,_>>>()?;
    let claims: BTreeMap<_, _> = s.claims.iter().map(|(k, c)| (k, record(c))).collect();
    let mut value = if codec == 1 {
        json!({"codec":1,"revision":s.revision,"sequence":s.sequence,
            "broker":record(&s.broker),"fence_complete":s.fence_complete,"claims":claims,
            "operations":operations,"nonces":s.nonces,"attempt_ids":s.attempt_ids})
    } else {
        json!({"codec":2,"revision":s.revision,"sequence":s.sequence,
            "broker":record(&s.broker),"fence_complete":s.fence_complete,
            "policy_selection":s.policy_selection,"claims":claims,
            "operations":operations,"nonces":s.nonces,"attempt_ids":s.attempt_ids})
    };
    if codec == 3 {
        value["codec"] = json!(3);
        value["native_policy"] = json!(s.native_policy);
        value["legacy_links"] = json!(s.legacy_links);
        value["retry_aliases"] = json!(s.retry_aliases);
    }
    if !s.output_collections.is_empty() {value["output_collections"]=json!(s.output_collections);}
    if !s.diagnostics.is_empty() {value["diagnostics"]=json!(s.diagnostics);}
    let bytes = serde_json::to_vec(&value).map_err(|_| "quarantined")?;
    if bytes.len() > MAX_IMAGE {
        return Err("bounds_exceeded");
    }
    Ok(bytes)
}
pub(super) fn encode(s: &DomainState) -> Result<Vec<u8>> {
    // Preserve codec-1 bytes for legacy state until the first policy-selection
    // event adopts the existing domain into codec 2.
    encode_kind(
        s,
        if s.native_policy.is_some() {
            3
        } else {
            u64::from(s.policy_selection.is_some()) + 1
        },
    )
}
#[cfg(test)]
pub(super) fn encode_legacy(s: &DomainState) -> Result<Vec<u8>> {
    encode_kind(s, 1)
}
fn text(v: &Value) -> Result<&str> {
    v.as_str().ok_or("quarantined")
}
fn array(v: &Value) -> Result<&Vec<Value>> {
    v.as_array().ok_or("quarantined")
}
fn object(v: &Value) -> Result<&serde_json::Map<String, Value>> {
    v.as_object().ok_or("quarantined")
}
fn read_record(v: &Value, def: &str) -> Result<Record> {
    let a = array(v)?;
    if a.len() != 2 || a[0] != def {
        return Err("quarantined");
    }
    climax_contracts::wire::decode(text(&a[1])?.as_bytes(), def, false)
}
fn read_optional(v: &Value, def: &str) -> Result<Option<Record>> {
    if v.is_null() {
        Ok(None)
    } else {
        read_record(v, def).map(Some)
    }
}
fn read_proof(v: &Value) -> Result<RecoveryProof> {
    Ok(RecoveryProof {
        owner: v["owner"].clone(),
        plan_digest: text(&v["plan_digest"])?.into(),
        attempt_id: text(&v["attempt_id"])?.into(),
        actor: text(&v["actor"])?.into(),
        proof_ref: text(&v["proof_ref"])?.into(),
        query_contract: v["query_contract"].clone(),
        absent_predicate: v["absent_predicate"].clone(),
    })
}
fn strings(v: &Value) -> Result<BTreeSet<String>> {
    array(v)?
        .iter()
        .map(|v| text(v).map(str::to_owned))
        .collect()
}
pub(super) fn decode(bytes: &[u8]) -> Result<DomainState> {
    if bytes.len() > MAX_IMAGE {
        return Err("bounds_exceeded");
    }
    let v: Value = serde_json::from_slice(bytes).map_err(|_| "quarantined")?;
    let codec = v["codec"].as_u64().ok_or("quarantined")?;
    if ![1, 2, 3].contains(&codec) {
        return Err("quarantined");
    }
    let claims = object(&v["claims"])?
        .iter()
        .map(|(k, c)| Ok((k.clone(), read_record(c, "retry-claim")?)))
        .collect::<Result<_>>()?;
    let operations = object(&v["operations"])?
        .iter()
        .map(|(id, o)| {
            let attempts = array(&o["attempts"])?
                .iter()
                .map(|a| {
                    Ok(Attempt {
                        permit: read_record(&a["permit"], "t1")?,
                        consumption: read_optional(&a["consumption"], "consumption")?,
                        receipt: read_optional(&a["receipt"], "receipt")?,
                        settlement: read_optional(&a["settlement"], "t2")?,
                        recoveries: array(&a["recoveries"])?
                            .iter()
                            .map(read_proof)
                            .collect::<Result<_>>()?,
                    })
                })
                .collect::<Result<_>>()?;
            Ok((
                id.clone(),
                Operation {
                    plan: if let Some(e) = o.get("online_evidence") {
                        ResolvedPlan::restore_online(
                            read_record(&o["plan"], "plan")?,
                            read_record(&o["request"], "public-request")?,
                            climax_contracts::native::Record::decode(
                                text(e)?.as_bytes(),
                                "signed-evidence",
                                true,
                            )?,
                        )?.with_offline_caller(o.get("offline_caller").map(|v|climax_contracts::native::Record::decode(text(v)?.as_bytes(),"signed-evidence",true)).transpose()?)?
                    } else {
                        ResolvedPlan::restore(
                            read_record(&o["plan"], "plan")?,
                            read_record(&o["request"], "public-request")?,
                        )?
                    },
                    t0: read_record(&o["t0"], "t0")?,
                    attempts,
                    prestart: read_optional(&o["prestart"], "prestart-evidence")?,
                    settlement: read_optional(&o["settlement"], "t2")?,
                    cancel_requested: o["cancel_requested"].as_bool().ok_or("quarantined")?,
                    retry_actor: if o["retry_actor"].is_null() {
                        None
                    } else {
                        Some(text(&o["retry_actor"])?.into())
                    },
                },
            ))
        })
        .collect::<Result<_>>()?;
    let s = DomainState {
        revision: v["revision"].as_u64().ok_or("quarantined")?,
        sequence: v["sequence"].as_i64().ok_or("quarantined")?,
        broker: read_record(&v["broker"], "component")?,
        fence_complete: v["fence_complete"].as_bool().ok_or("quarantined")?,
        policy_selection: if codec == 1 || v["policy_selection"].is_null() {
            None
        } else {
            Some(v["policy_selection"].clone())
        },
        native_policy: if codec == 3 {
            Some(v["native_policy"].clone())
        } else {
            None
        },
        legacy_links: if codec == 3 {
            array(&v["legacy_links"])?.clone()
        } else {
            vec![]
        },
        retry_aliases: if codec == 3 {
            object(&v["retry_aliases"])?
                .iter()
                .map(|(k, v)| Ok((k.clone(), text(v)?.into())))
                .collect::<Result<_>>()?
        } else {
            BTreeMap::new()
        },
        claims,
        operations,
        nonces: strings(&v["nonces"])?,
        attempt_ids: strings(&v["attempt_ids"])?,
        diagnostics: match v.get("diagnostics") {
            None=>BTreeMap::new(),Some(rows)=>object(rows)?.iter().map(|(key,row)|(key.clone(),row.clone())).collect(),
        },
        output_collections: match v.get("output_collections") {
            None=>BTreeMap::new(),Some(rows)=>object(rows)?.iter().map(|(k,v)|(k.clone(),v.clone())).collect(),
        },
    };
    s.validate()?;
    // Closed, deterministic disk vocabulary: also rejects duplicate keys, aliases,
    // unknown fields and noncanonical storage encodings without changing M01 bytes.
    if encode_kind(&s, codec)? != bytes {
        return Err("quarantined");
    }
    Ok(s)
}
