//! Broker-owned host-control inspection projection.
//!
//! This module owns no state. It projects the existing broker Operation records
//! and, for collection, the already-authenticated LocalSupervisor control result.
//! It cannot issue T0/T1, settle T2, grant approval, or retry work.
use crate::{
    broker::Broker,
    decisions::require,
    local::{Command, LocalSupervisor},
    plan::HostAuthority,
    store::{DomainStore, Operation},
};
use climax_contracts::{
    Result,
    canonical::{digest, unhex},
    schema::{Record, validate},
};
use serde_json::{Value, json};

const OUTPUT_BATCH_STREAM_BYTES: usize = 8_192;
const VIEWS: [&str; 6] = [
    "status",
    "operation",
    "approval",
    "evidence",
    "receipt",
    "collection",
];

fn attempt<'a>(
    op: &'a Operation,
    requested: Option<&str>,
) -> Result<Option<&'a crate::store::Attempt>> {
    if let Some(id) = requested {
        validate(&json!(id), "id")?;
        return op
            .attempts()
            .iter()
            .find(|a| a.permit().value()["attempt_id"] == id)
            .map(Some)
            .ok_or("invalid_transition");
    }
    Ok(op.attempts().last())
}

pub(crate) fn public_projection(op: &Operation) -> Result<Value> {
    let t0 = op.t0().value();
    let settlement = op.settlement().map(Record::value);
    let settlement_digest = settlement.map(|t2| digest("settlement", t2)).transpose()?;
    let sequence = settlement
        .map(|t2| t2["sequence"].clone())
        .unwrap_or_else(|| t0["sequence"].clone());
    let state = if op.terminal() {
        "terminal"
    } else if op.outcome() == "outcome_unknown" {
        "outcome_unknown"
    } else if !op.attempts().is_empty() {
        "possible_start"
    } else {
        "reserved"
    };
    Ok(json!({
        "schema":"climax.projection/1",
        "owner":op.plan().value()["owner"],
        "sequence":sequence,
        "state":state,
        "settlement_digest":settlement_digest,
        "authoritative":false
    }))
}

fn collection(
    op: &Operation,
    selected: Option<&crate::store::Attempt>,
    cursor: u64,
    physical: Option<&Value>,
) -> Result<(Value, Value)> {
    let physical = physical.ok_or("binding_mismatch")?;
    let response = Record::from_value(physical["response"].clone(), "supervisor-response")?;
    let response = response.value();
    require(
        response["action"] == "collect" && response["disposition"] == "collected",
        "binding_mismatch",
    )?;
    require(
        response["owner"] == op.plan().value()["owner"],
        "foreign_owner",
    )?;
    require(response["cursor"] == json!(cursor), "binding_mismatch")?;
    let selected = selected.ok_or("invalid_transition")?;
    require(
        response["attempt_id"] == selected.permit().value()["attempt_id"],
        "binding_mismatch",
    )?;
    require(
        response["plan_digest"] == op.plan().digest(),
        "binding_mismatch",
    )?;
    let output = &response["output"];
    require(
        !output.is_null() && response["output_digest"] == digest("output", output)?,
        "binding_mismatch",
    )?;
    validate(output, "output-batch")?;
    let stdout = unhex(output["stdout_hex"].as_str().ok_or("schema_invalid")?)?;
    let stderr = unhex(output["stderr_hex"].as_str().ok_or("schema_invalid")?)?;
    require(
        stdout.len() <= OUTPUT_BATCH_STREAM_BYTES && stderr.len() <= OUTPUT_BATCH_STREAM_BYTES,
        "bounds_exceeded",
    )?;
    let nonempty = !stdout.is_empty() || !stderr.is_empty();
    let current = output["cursor"].as_u64().ok_or("schema_invalid")?;
    let next = output["next_cursor"].as_u64().ok_or("schema_invalid")?;
    require(
        current == cursor && next == current + if nonempty { 1 } else { 0 },
        "binding_mismatch",
    )?;
    require(nonempty || output["eof"] == true, "binding_mismatch")?;
    if output["eof"] == true {
        let receipt = selected.receipt().ok_or("binding_mismatch")?;
        require(
            receipt.value()["facts"]["output"] == "proven",
            "binding_mismatch",
        )?;
        require(
            response["receipt_digest"] == digest("receipt", receipt.value())?,
            "binding_mismatch",
        )?;
    }
    Ok((output.clone(), response["output_digest"].clone()))
}

pub fn project(
    op: &Operation,
    view: &str,
    requested_attempt: Option<&str>,
    cursor: u64,
    physical: Option<&Value>,
) -> Result<Value> {
    require(VIEWS.contains(&view), "schema_invalid")?;
    validate(&json!(cursor), "uint")?;
    require(view == "collection" || cursor == 0, "schema_invalid")?;
    require(
        !matches!(view, "operation" | "evidence" | "receipt" | "collection")
            || requested_attempt.is_some(),
        "invalid_transition",
    )?;

    let selected = attempt(op, requested_attempt)?;
    let p = op.plan().value();
    let authority = &p["authority"];
    let approval = if authority["approval"] == "standing" {
        json!({"status":"not_required","grant_ref":authority["grant"]["ref"],"approval_evidence_ref":null})
    } else {
        require(
            authority["approval"] == "exact_plan" && !authority["approval_evidence_ref"].is_null(),
            "authority_denied",
        )?;
        json!({"status":"satisfied","grant_ref":authority["grant"]["ref"],"approval_evidence_ref":authority["approval_evidence_ref"]})
    };

    let (output, output_digest) = if view == "collection" {
        collection(op, selected, cursor, physical)?
    } else {
        (Value::Null, Value::Null)
    };

    let attempt_id = selected
        .map(|a| a.permit().value()["attempt_id"].clone())
        .unwrap_or(Value::Null);
    let selected_settlement = if requested_attempt.is_some() {
        selected.and_then(|a| a.settlement()).map(Record::value)
    } else {
        op.settlement().map(Record::value)
    };
    let selected_prestart = if requested_attempt.is_none() && selected.is_none() {
        op.prestart().map(Record::value)
    } else {
        None
    };
    Ok(json!({
        "schema":"climax.control-inspection-result/1",
        "view":view,
        "owner":p["owner"],
        "target":{
            "project_id":p["identity"]["principal"]["project"],
            "host_ref":p["identity"]["host_ref"],
            "host_generation":p["identity"]["host_generation"]
        },
        "projection":public_projection(op)?,
        "plan_digest":op.plan().digest(),
        "invocation_digest":p["invocation_digest"],
        "approval":approval,
        "t0":op.t0().value(),
        "attempt_id":attempt_id,
        "t1":selected.map(|a| a.permit().value()),
        "consumption":selected.and_then(|a| a.consumption()).map(Record::value),
        "receipt":selected.and_then(|a| a.receipt()).map(Record::value),
        "prestart":selected_prestart,
        "settlement":selected_settlement,
        "output":output,
        "output_digest":output_digest,
        "authoritative":false
    }))
}

/// Read-only broker projection for status/operation/approval/evidence/receipt.
pub fn read<S: DomainStore, H: HostAuthority>(
    broker: &Broker<S>,
    owner: &Value,
    view: &str,
    attempt_id: Option<&str>,
    host: &H,
) -> Result<Value> {
    require(view != "collection", "schema_invalid")?;
    let op = broker.status(owner, host)?;
    project(&op, view, attempt_id, 0, None)
}

/// Exact collection integration: use the existing physical collect path once,
/// then project the broker state after any authenticated receipt/T2 observation.
pub async fn collect<S: DomainStore, H: HostAuthority>(
    local: &mut LocalSupervisor,
    broker: &mut Broker<S>,
    owner: &Value,
    command: Command<'_>,
    host: &H,
) -> climax_ipc::Result<Value> {
    require(command.action == "collect", "schema_invalid")?;
    let attempt_id = command.attempt.to_owned();
    let cursor = command.cursor;
    let result = local.control(broker, owner, command, host).await?;
    let physical = &result["physical"];
    require(!physical.is_null(), "binding_mismatch")?;
    let op = broker.status(owner, host)?;
    project(&op, "collection", Some(&attempt_id), cursor, Some(physical)).map_err(Into::into)
}

/// Concrete handler for the protected broker's inspection method.
/// Authentication evidence is verified by the protected broker transport before
/// this core is called; the reference is retained only for exact request binding.
pub async fn dispatch<S: DomainStore, H: HostAuthority>(
    local: &mut LocalSupervisor,
    broker: &mut Broker<S>,
    request: &Value,
    host: &H,
) -> climax_ipc::Result<Value> {
    let object = request.as_object().ok_or("schema_invalid")?;
    let mut actual: Vec<&str> = object.keys().map(String::as_str).collect();
    actual.sort_unstable();
    let mut expected = vec![
        "attempt_id",
        "auth_evidence_ref",
        "cursor",
        "owner",
        "request_id",
        "schema",
        "view",
    ];
    expected.sort_unstable();
    require(actual == expected, "schema_invalid")?;
    require(
        request["schema"] == "climax.control-inspection/1",
        "unsupported_version",
    )?;
    validate(&request["owner"], "owner")?;
    validate(&request["auth_evidence_ref"], "id")?;
    validate(&request["request_id"], "id")?;
    validate(&request["cursor"], "uint")?;
    let view = request["view"].as_str().ok_or("schema_invalid")?;
    require(VIEWS.contains(&view), "schema_invalid")?;
    let attempt_id = if request["attempt_id"].is_null() {
        None
    } else {
        Some(request["attempt_id"].as_str().ok_or("schema_invalid")?)
    };
    let cursor = request["cursor"].as_u64().ok_or("schema_invalid")?;
    require(view == "collection" || cursor == 0, "schema_invalid")?;
    if view == "collection" {
        let attempt_id = attempt_id.ok_or("invalid_transition")?;
        let command = Command {
            action: "collect",
            attempt: attempt_id,
            request_id: request["request_id"].as_str().ok_or("schema_invalid")?,
            nonce: None,
            actor: None,
            cursor,
            stdin: &[],
            pretty: false,
        };
        collect(local, broker, &request["owner"], command, host).await
    } else {
        read(broker, &request["owner"], view, attempt_id, host).map_err(Into::into)
    }
}
