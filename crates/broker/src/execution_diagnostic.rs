//! A collected failure or unknown result. This retained projection cannot issue
//! a permit and contains no invocation, credentials, authorization, or T0/T1.
use crate::{decisions::require, store::Operation};
use climax_contracts::{Result, canonical::{raw_digest, unhex}, schema::validate};
use serde_json::{Value, json};

pub(crate) const MAX_RESULTS:usize=256;
pub(crate) const MAX_BYTES:usize=8*1024*1024;

pub(crate) fn entry_bytes(id:&str,result:&Value)->Result<usize> {
    Ok(serde_json::to_vec(&(id,result)).map_err(|_|"retention_binding")?.len()+1)
}

pub(crate) fn project(op: &Operation, output: Vec<Value>) -> Result<Value> {
    require(op.result_disposable() && op.outcome()!="success","retention_active")?;
    let plan=op.plan().value();
    let identity=&plan["identity"];
    let target=json!({"host_ref":identity["host_ref"],"host_generation":identity["host_generation"],
        "broker_ref":identity["broker"]["ref"],"broker_generation":identity["broker"]["generation"]});
    let receipt=op.attempts().last().and_then(|attempt|attempt.receipt()).map(|receipt|receipt.value());
    let prestart=op.prestart().map(|record|record.value());
    require(receipt.is_some() || prestart.is_some(),"retention_binding")?;
    let facts=receipt.or(prestart).ok_or("retention_binding")?;
    let output_proven=facts["facts"]["output"]=="proven";
    let (stdout,stderr,eof)=verify_output(&output)?;
    if let Some(receipt)=receipt {
        for (stream,bytes) in [("stdout",&stdout),("stderr",&stderr)] {
            require(receipt[stream]["retained_bytes"].as_u64()==Some(bytes.len() as u64)
                && receipt[stream]["digest"]==raw_digest(bytes),"retention_output")?;
        }
    } else {
        require(stdout.is_empty() && stderr.is_empty(),"retention_output")?;
    }
    require(output_proven==eof,"retention_output")?;
    let reason=if let Some(prestart)=prestart {prestart["disposition"].clone()} else {
        facts["facts"]["exit"].clone()
    };
    let exit_code=facts["facts"]["command_exit_codes"].as_array().and_then(|codes|
        codes.iter().find_map(|code|code.as_u64().filter(|code|*code!=0)));
    let value=json!({"owner":plan["owner"],"target":target,"initiator":identity["principal"],
        "workspace":crate::online::workspace_resource(identity),"plan_digest":op.plan().digest(),
        "retry_slot":op.t0().value()["retry_slot"],"request_digest":raw_digest(op.plan().request().original_bytes()),
        "created_ms":plan["created_ms"],"outcome":op.outcome(),"terminal":op.terminal(),
        "reason":reason,"exit_code":exit_code,"cancel_requested":op.cancel_requested(),
        "truncated":facts["facts"]["truncated"]==true,"output":output});
    check(&value)?;
    Ok(value)
}

pub(crate) fn check(value:&Value) -> Result<()> {
    crate::output_collection::fields(value,&["owner","target","initiator","workspace","plan_digest",
        "retry_slot","request_digest","created_ms","outcome","terminal","reason","exit_code",
        "cancel_requested","truncated","output"])?;
    validate(&value["owner"],"owner")?;
    if value["initiator"]["schema"]=="climax.native-subject/1" {
        climax_contracts::native::validate(&value["initiator"],"native-subject")?;
    } else {
        validate(&value["initiator"],"principal")?;
    }
    for key in ["plan_digest","retry_slot","request_digest"] {validate(&value[key],"digest")?;}
    for key in ["host_ref","broker_ref"] {validate(&value["target"][key],"id")?;}
    for key in ["host_generation","broker_generation"] {validate(&value["target"][key],"generation")?;}
    crate::output_collection::fields(&value["target"],&["host_ref","host_generation","broker_ref","broker_generation"])?;
    require(value["target"]["broker_ref"]==value["owner"]["broker_ref"]
        && value["target"]["broker_generation"]==value["owner"]["broker_generation"],"retention_binding")?;
    require(value["created_ms"].as_i64().is_some_and(|time|time>=0)
        && value["terminal"].is_boolean() && value["truncated"].is_boolean() && value["cancel_requested"].is_boolean()
        && (value["exit_code"].is_null() || value["exit_code"].as_u64().is_some_and(|code|(1..=255).contains(&code)))
        && value["outcome"].as_str().is_some_and(|outcome|matches!(outcome,
            "failure"|"outcome_unknown"|"cancelled_not_started"))
        && value["reason"].as_str().is_some_and(|reason|matches!(reason,
            "zero"|"nonzero"|"signal"|"unknown"|"not_applicable"|"preparation_failed"|"cancelled_before_start")),
        "retention_binding")?;
    verify_output(value["output"].as_array().ok_or("retention_output")?)?;
    Ok(())
}

fn verify_output(rows:&[Value]) -> Result<(Vec<u8>,Vec<u8>,bool)> {
    let mut stdout=Vec::new();
    let mut stderr=Vec::new();
    let mut cursor=0u64;
    let mut eof=false;
    // One collection row per observed block, followed by the original EOF.
    require(rows.len()<=131_073,"retention_output")?;
    for row in rows {
        validate(row,"output-batch")?;
        require(!eof && row["cursor"].as_u64()==Some(cursor),"retention_output")?;
        let out=unhex(row["stdout_hex"].as_str().ok_or("retention_output")?)?;
        let err=unhex(row["stderr_hex"].as_str().ok_or("retention_output")?)?;
        let nonempty=!out.is_empty() || !err.is_empty();
        eof=row["eof"]==true;
        require(nonempty || eof,"retention_output")?;
        cursor+=u64::from(nonempty);
        require(row["next_cursor"].as_u64()==Some(cursor)
            && stdout.len()+out.len()<=65536 && stderr.len()+err.len()<=65536,"retention_output")?;
        stdout.extend(out);
        stderr.extend(err);
    }
    Ok((stdout,stderr,eof))
}

pub(crate) fn response(value:&Value, q:&Value) -> Result<Value> {
    require(value["owner"]==q["owner"] && q.get("delivery_ack").is_none(),"retention_binding")?;
    require(q["action"]=="status" || q["action"]=="collect","history_unavailable")?;
    let mut result=json!({"schema":"climax.command-diagnostic/1","owner":value["owner"],
        "initiator":value["initiator"],"outcome":value["outcome"],"terminal":value["terminal"],
        "cancel_requested":value["cancel_requested"],"reason":value["reason"],"exit_code":value["exit_code"],
        "truncated":value["truncated"]});
    if q["action"]=="collect" {
        let cursor=q["cursor"].as_u64().ok_or("retention_output")?;
        let rows=value["output"].as_array().ok_or("retention_output")?;
        let output=if let Some(row)=rows.iter().find(|row|row["cursor"].as_u64()==Some(cursor)) {
            row.clone()
        } else if rows.last().is_some_and(|row|row["eof"]==true && row["next_cursor"]==cursor) {
            json!({"cursor":cursor,"next_cursor":cursor,"stdout_hex":"","stderr_hex":"","eof":true})
        } else {
            Value::Null
        };
        result["output"]=output;
        result["cursor"]=q["cursor"].clone();
    }
    Ok(result)
}
