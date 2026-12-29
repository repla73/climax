//! Pure contract decisions. Boolean proof inputs are synthetic/already verified facts,
//! never wire authentication. Only the broker transaction API may change modeled state.
use climax_contracts::{
    Result,
    canonical::{canonical, committed, unhex},
    schema::Record,
    wire::{digest, validate},
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub(crate) fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(code) }
}
pub(crate) fn arr(v: &Value) -> &[Value] {
    v.as_array().expect("validated array")
}
pub(crate) fn num(v: &Value) -> i64 {
    v.as_i64().expect("validated integer")
}
pub(crate) fn text(v: &Value) -> &str {
    v.as_str().expect("validated string")
}
/// A higher endpoint sequence may refine uncertainty, but cannot erase known
/// physical truth. Both settlement and the store boundary enforce this history.
pub(crate) fn receipt_successor(old: &Record, next: &Record) -> Result<()> {
    if old == next {
        return Ok(());
    }
    require(
        num(&next.value()["sequence"]) > num(&old.value()["sequence"]),
        "invalid_transition",
    )?;
    require(
        old.value()["facts"]["start"] != "started" || next.value()["facts"]["start"] == "started",
        "invalid_transition",
    )?;
    if old.value()["facts"]["exit"] != "unknown" {
        require(
            old.value()["facts"]["exit"] == next.value()["facts"]["exit"],
            "binding_mismatch",
        )?;
    }
    Ok(())
}
#[allow(unused_imports)]
pub use climax_contracts::authorization::{check_bounds, intersect, within};

pub use climax_contracts::authorization::check_invocation;
pub fn check_plan(
    plan: &Value,
    current: &Value,
    now_ms: i64,
    auth_verified: bool,
    approval_verified: bool,
) -> Result<&'static str> {
    if plan["schema"] == "climax.plan/2" {
        return climax_contracts::authorization::check_native_plan(
            plan,
            current,
            now_ms,
            auth_verified,
            approval_verified,
        );
    }
    validate(plan, "plan")?;
    require(plan["bounds"]["lifetime"]["kind"] != "until_revoked", "authority_denied")?;
    validate(current, "identity")?;
    validate(&json!(now_ms), "uint")?;
    require(auth_verified, "authority_denied")?;
    require(plan["identity"] == *current, "stale_identity")?;
    let id = &plan["identity"];
    let b = &plan["bounds"];
    let a = &plan["authority"];
    let g = &a["grant"];
    let broker = &plan["components"]["broker"];
    require(
        broker["ref"] == id["broker"]["ref"] && broker["generation"] == id["broker"]["generation"],
        "binding_mismatch",
    )?;
    let components: Vec<_> = plan["components"]
        .as_object()
        .expect("validated components")
        .values()
        .filter(|c| !c.is_null())
        .collect();
    for k in ["ref", "store_uuid"] {
        require(
            components
                .iter()
                .map(|c| text(&c[k]))
                .collect::<BTreeSet<_>>()
                .len()
                == components.len(),
            "binding_mismatch",
        )?;
    }
    let o = &plan["owner"];
    require(
        o["store_uuid"] == broker["store_uuid"]
            && o["store_generation"] == broker["store_generation"]
            && o["runtime"] == "climax-target",
        "binding_mismatch",
    )?;
    require(
        o["operation_id"] == plan["operation_id"]
            && o["broker_ref"] == id["broker"]["ref"]
            && o["broker_generation"] == id["broker"]["generation"],
        "binding_mismatch",
    )?;
    require(
        plan["retry"]["principal"] == id["principal"] && plan["retry"]["scope"] == b["scope"],
        "binding_mismatch",
    )?;
    require(
        b["scope"]["host_ref"] == id["host_ref"]
            && b["run_as"] == id["run_as"]["ref"]
            && b["profile_digest"] == id["profile"]["policy_digest"],
        "binding_mismatch",
    )?;
    if b["scope"]["kind"] == "workspace" {
        require(
            !id["workspace"].is_null()
                && id["workspace"]["ref"] == b["scope"]["workspace_ref"]
                && plan["invocation"]["cwd"]["root_identity"] == id["workspace"]["root_identity"],
            "binding_mismatch",
        )?;
    } else {
        require(id["workspace"].is_null(), "binding_mismatch")?;
    }
    check_invocation(&plan["invocation"])?;
    require(
        plan["invocation_digest"] == digest("invocation", &plan["invocation"])?,
        "binding_mismatch",
    )?;
    for c in [
        &g["ceiling"],
        &a["local_ceiling"],
        &a["workspace_ceiling"],
        &a["run_as_ceiling"],
    ] {
        within(b, c)?;
    }
    require(
        g["principal"] == id["principal"]
            && g["host_ref"] == id["host_ref"]
            && g["host_generation"] == id["host_generation"]
            && g["policy_epoch"] == id["policy_epoch"],
        "authority_denied",
    )?;
    let skew = num(&a["max_clock_skew_ms"]);
    require(
        num(&g["not_before_ms"]) <= now_ms - skew && now_ms + skew < num(&g["expires_ms"]),
        "authority_denied",
    )?;
    let lifetime = num(&g["expires_ms"]) - num(&g["not_before_ms"]);
    require(
        lifetime > 0 && lifetime <= num(&a["max_grant_lifetime_ms"]),
        "authority_denied",
    )?;
    require(num(&plan["created_ms"]) <= now_ms, "authority_denied")?;
    if b["lifetime"]["kind"] == "bounded" {
        require(
            now_ms + skew < num(&b["lifetime"]["deadline_ms"]),
            "authority_denied",
        )?;
    }
    require(
        !a["delegation_ref"].is_null() == (a["membership_mode"] == "coordinated"),
        "authority_denied",
    )?;
    require(
        !a["approval_evidence_ref"].is_null() == (a["approval"] == "exact_plan"),
        "authority_denied",
    )?;
    if a["approval"] == "exact_plan" {
        require(approval_verified, "authority_denied")?;
    }
    if is_admin(plan) {
        require(!plan["components"]["helper"].is_null(), "unready")?;
    }
    for e in arr(&plan["invocation"]["environment"]) {
        if e["kind"] == "secret_ref" {
            require(arr(&b["secrets"]).contains(&e["ref"]), "authority_denied")?;
        }
    }
    Ok("valid_plan")
}
pub(crate) fn is_admin(plan: &Value) -> bool {
    plan["bounds"]["native_privilege"] == "scoped_admin"
        || plan["bounds"]["native_privilege"] == "host_root"
}
pub(crate) fn endpoint(plan: &Value) -> &Value {
    &plan["components"][if is_admin(plan) {
        "helper"
    } else {
        "supervisor"
    }]
}
pub fn retry_slot(identity: &Value) -> Result<String> {
    if identity["schema"] == "climax.retry-identity/2" {
        return climax_contracts::migration::slot(identity);
    }
    validate(identity, "retry_identity")?;
    digest(
        "retry-slot",
        &json!({"principal":identity["principal"],"scope":identity["scope"],"namespace":identity["namespace"],"key":identity["key"]}),
    )
}
pub fn retry_decision(
    identity: &Value,
    fingerprint: &Value,
    claim: Option<&Value>,
    fence_complete: bool,
    target_store_uuid: &str,
    legacy_match_verified: bool,
) -> Result<&'static str> {
    validate(identity, "retry_identity")?;
    validate(fingerprint, "digest")?;
    require(fence_complete, "quarantined")?;
    let Some(c) = claim else {
        return Ok("new_t0_eligible");
    };
    validate(c, "retry-claim")?;
    let slot = retry_slot(&c["retry"])?;
    require(
        c["slot_digest"] == slot && slot == retry_slot(identity)?,
        "binding_mismatch",
    )?;
    require(
        identity["request_contract"] == c["retry"]["request_contract"]
            && *fingerprint == c["request_fingerprint"],
        "retry_conflict",
    )?;
    require(c["comparison"] != "unverifiable", "retry_unverifiable")?;
    if c["comparison"] == "exact_bytes" {
        require(!c["original_request_hex"].is_null(), "binding_mismatch")?;
        let original = committed(&unhex(text(&c["original_request_hex"]))?)?;
        require(
            digest("request", &original)? == *fingerprint,
            "binding_mismatch",
        )?;
        require(
            c["retry"]["request_contract"] == "climax.public-request/1",
            "retry_unverifiable",
        )?;
        validate(&original, "public-request")?;
        require(original["retry"] == c["retry"], "binding_mismatch")?;
    } else {
        require(
            !c["legacy_digest_domain"].is_null() && legacy_match_verified,
            "retry_unverifiable",
        )?;
    }
    if c["kind"] == "foreign_tombstone" {
        require(
            !c["source"].is_null() && c["owner"]["store_uuid"] != target_store_uuid,
            "binding_mismatch",
        )?;
        require(
            c["source"]["store_uuid"] == c["owner"]["store_uuid"]
                && c["source"]["store_generation"] == c["owner"]["store_generation"],
            "binding_mismatch",
        )?;
        return Ok(if c["terminal_projection"].is_null() {
            "route_foreign_owner"
        } else {
            "reference_foreign_terminal"
        });
    }
    require(
        c["owner"]["store_uuid"] == target_store_uuid
            && c["owner"]["runtime"] == "climax-target"
            && c["source"].is_null(),
        "binding_mismatch",
    )?;
    Ok("query_local_owner")
}
pub(crate) fn bind_t0(t0: &Value, plan: &Value) -> Result<()> {
    validate(t0, "t0")?;
    validate(plan, "plan")?;
    require(
        (plan["schema"] == "climax.plan/2") == (t0["schema"] == "climax.t0/2"),
        "unsupported_version",
    )?;
    require(
        t0["plan_digest"] == digest("plan", plan)?
            && t0["invocation_digest"] == plan["invocation_digest"],
        "binding_mismatch",
    )?;
    require(
        t0["identity"] == plan["identity"] && t0["owner"] == plan["owner"],
        "binding_mismatch",
    )?;
    require(
        t0["retry_slot"] == retry_slot(&plan["retry"])?
            && t0["request_fingerprint"] == plan["request_fingerprint"],
        "binding_mismatch",
    )
}
pub(crate) fn bind_permit(t0: &Value, p: &Value, plan: &Value) -> Result<()> {
    validate(p, "t1")?;
    bind_t0(t0, plan)?;
    require(
        (plan["schema"] == "climax.plan/2") == (p["schema"] == "climax.t1/2"),
        "unsupported_version",
    )?;
    for k in ["owner", "identity", "plan_digest", "invocation_digest"] {
        require(t0[k] == p[k], "binding_mismatch")?;
    }
    require(
        p["t0_sequence"] == t0["sequence"] && num(&p["sequence"]) > num(&t0["sequence"]),
        "binding_mismatch",
    )?;
    if plan["schema"] == "climax.plan/2" {
        for k in ["authority_evidence_digest", "lease_derivation_digest"] {
            require(p[k] == t0[k], "binding_mismatch")?;
        }
    }
    require(p["endpoint"] == *endpoint(plan), "binding_mismatch")
}
pub(crate) fn bind_consumption(p: &Value, c: &Value) -> Result<()> {
    validate(p, "t1")?;
    validate(c, "consumption")?;
    require(
        (p["schema"] == "climax.t1/2") == (c["schema"] == "climax.consumption/2"),
        "unsupported_version",
    )?;
    require(
        c["permit_digest"] == digest("permit", p)?
            && c["attempt_id"] == p["attempt_id"]
            && c["owner"] == p["owner"]
            && c["endpoint"] == p["endpoint"],
        "binding_mismatch",
    )
}
#[allow(clippy::too_many_arguments)]
pub fn start_decision(
    t0: &Value,
    p: &Value,
    plan: &Value,
    consumption: Option<&Value>,
    now_ms: i64,
    ready: bool,
    current: &Value,
    auth_verified: bool,
    approval_verified: bool,
    settled: bool,
    foreign: bool,
) -> Result<&'static str> {
    validate(t0, "t0")?;
    validate(p, "t1")?;
    validate(plan, "plan")?;
    require(!foreign, "foreign_owner")?;
    require(!settled, "invalid_transition")?;
    bind_permit(t0, p, plan)?;
    if let Some(c) = consumption {
        bind_consumption(p, c)?;
        return Ok("query_existing_attempt");
    }
    check_plan(plan, current, now_ms, auth_verified, approval_verified)?;
    require(ready, "unready")?;
    require(
        num(&p["not_before_ms"]) <= now_ms
            && now_ms < num(&p["expires_ms"])
            && if plan["schema"] == "climax.plan/2" {
                let end = p["expires_ms"].as_u64().ok_or("schema_invalid")?;
                climax_contracts::validity::entitlement(&plan["authority"]["entitlement"])?.cap(end) == end
            } else { num(&p["expires_ms"]) <= num(&plan["authority"]["grant"]["expires_ms"]) },
        "authority_denied",
    )?;
    Ok("consume_before_possible_start")
}
pub fn settlement(
    f: &Value,
    required: &Value,
    prestart_disposition: Option<&str>,
) -> Result<&'static str> {
    validate(f, "facts")?;
    require(
        required
            .as_array()
            .is_some_and(|a| a.iter().all(Value::is_string)),
        "schema_invalid",
    )?;
    if f["start"] == "not_started" {
        require(
            !f["absence_proof"].is_null()
                && f["exit"] == "not_applicable"
                && f["publication"] == "not_applicable"
                && f["semantic"] == "not_required"
                && f["transfer_receipt"].is_null()
                && f["truncated"] == false,
            "invalid_transition",
        )?;
        if f["cleanup"] != "proven"
            || f["residue"] != "none"
            || f["output"] != "proven"
            || f["cancel"] == "requested"
        {
            return Ok("outcome_unknown");
        }
        if prestart_disposition == Some("preparation_failed") {
            require(f["cancel"] == "none", "invalid_transition")?;
            return Ok("failure");
        }
        require(
            (prestart_disposition.is_none()
                || prestart_disposition == Some("cancelled_before_start"))
                && f["cancel"] == "confirmed",
            "invalid_transition",
        )?;
        return Ok("cancelled_not_started");
    }
    require(prestart_disposition.is_none(), "invalid_transition")?;
    if f["start"] == "possible_start" {
        return Ok("outcome_unknown");
    }
    require(f["exit"] != "not_applicable", "invalid_transition")?;
    let mut unknown = f["exit"] == "unknown"
        || f["cleanup"] == "unknown"
        || f["residue"] == "unknown"
        || f["cancel"] == "requested";
    for k in ["output", "publication", "semantic"] {
        if arr(required).contains(&json!(k))
            && ["unknown", "not_applicable", "not_required"].contains(&text(&f[k]))
        {
            unknown = true;
        }
    }
    if f["residue"] == "transferred" && f["transfer_receipt"].is_null() {
        unknown = true;
    }
    if unknown {
        return Ok("outcome_unknown");
    }
    if ["nonzero", "signal"].contains(&text(&f["exit"]))
        || f["residue"] == "present"
        || f["publication"] == "failed"
        || f["semantic"] == "failed"
    {
        return Ok("failure");
    }
    Ok("success")
}
#[allow(clippy::too_many_arguments)]
pub fn settle_decision(
    t0: &Value,
    permit: Option<&Value>,
    consumption: Option<&Value>,
    receipt: Option<&Value>,
    t2: &Value,
    plan: &Value,
    prestart: Option<&Value>,
) -> Result<&'static str> {
    bind_t0(t0, plan)?;
    validate(t2, "t2")?;
    require(
        (plan["schema"] == "climax.plan/2") == (t2["schema"] == "climax.t2/2"),
        "unsupported_version",
    )?;
    for (record, schema) in [
        (receipt, "climax.receipt/2"),
        (prestart, "climax.prestart-evidence/2"),
    ] {
        if let Some(record) = record {
            require(
                (plan["schema"] == "climax.plan/2") == (record["schema"] == schema),
                "unsupported_version",
            )?;
        }
    }
    require(
        receipt.is_some() != prestart.is_some(),
        "invalid_transition",
    )?;
    let e = receipt.or(prestart).ok_or("invalid_transition")?;
    validate(
        e,
        if receipt.is_some() {
            "receipt"
        } else {
            "prestart-evidence"
        },
    )?;
    for v in [e, t2] {
        for k in ["owner", "plan_digest", "invocation_digest"] {
            require(v[k] == t0[k], "binding_mismatch")?;
        }
    }
    require(
        t2["t0_sequence"] == t0["sequence"]
            && num(&t2["sequence"]) > num(&t0["sequence"])
            && t2["facts"] == e["facts"],
        "binding_mismatch",
    )?;

    let disposition = if prestart.is_some() {
        require(
            permit.is_none()
                && consumption.is_none()
                && t2["attempt_id"].is_null()
                && t2["receipt_digest"].is_null(),
            "invalid_transition",
        )?;
        require(
            e["facts"]["start"] == "not_started"
                && e["no_t1_issued"] == true
                && e["dispatch_absent"] == true,
            "invalid_transition",
        )?;
        require(
            e["writer"] == plan["components"]["broker"]
                && e["t0_sequence"] == t0["sequence"]
                && num(&t0["sequence"]) < num(&e["sequence"])
                && num(&e["sequence"]) < num(&t2["sequence"]),
            "binding_mismatch",
        )?;
        require(
            t2["prestart_evidence_digest"] == digest("prestart", e)?,
            "binding_mismatch",
        )?;
        Some(text(&e["disposition"]))
    } else {
        require(
            t2["prestart_evidence_digest"].is_null()
                && t2["receipt_digest"] == digest("receipt", e)?,
            "binding_mismatch",
        )?;
        for k in ["stdout", "stderr"] {
            require(
                num(&e[k]["retained_bytes"])
                    <= num(&plan["bounds"]["limits"][format!("{k}_bytes")]),
                "binding_mismatch",
            )?;
        }
        let writer = &plan["components"][text(&e["writer_role"])];
        require(
            !writer.is_null() && e["writer"] == *writer,
            "binding_mismatch",
        )?;
        let p = permit.ok_or("invalid_transition")?;
        // Preserve the M01 single-defect invalid sequence classification.
        validate(p, "t1")?;
        require(
            num(&p["sequence"]) > num(&t0["sequence"]),
            "invalid_transition",
        )?;
        bind_permit(t0, p, plan)?;
        require(e["writer"] == p["endpoint"], "binding_mismatch")?;
        if e["facts"]["start"] == "not_started" {
            require(consumption.is_none(), "invalid_transition")?;
            unconsumed_cancellation(e)?;
        } else {
            let c = consumption.ok_or("invalid_transition")?;
            bind_consumption(p, c)?;
            require(e["consumption_digest"] == digest("consumption", c)?
                && num(&e["sequence"]) > num(&c["sequence"]), "binding_mismatch")?;
        }
        require(
            e["attempt_id"] == p["attempt_id"] && p["attempt_id"] == t2["attempt_id"],
            "binding_mismatch",
        )?;
        require(
            num(&t2["sequence"]) > num(&p["sequence"]),
            "binding_mismatch",
        )?;
        None
    };
    let result = settlement(
        &e["facts"],
        &plan["bounds"]["required_evidence"],
        disposition,
    )?;
    require(
        t2["outcome"] == result && t2["terminal"] == (result != "outcome_unknown"),
        "binding_mismatch",
    )?;
    Ok(result)
}
/// Only an authenticated native endpoint receipt can attest to an issued but
/// unconsumed cancellation. Callers first bind its writer to the exact original
/// T1 endpoint (supervisor or helper); this predicate never selects an owner.
/// Historical receipts still require consumption.
pub(crate) fn unconsumed_cancellation(e: &Value) -> Result<()> {
    require(e["schema"] == "climax.receipt/2"
        && ["supervisor", "helper"].contains(&e["writer_role"].as_str().unwrap_or(""))
        && e["consumption_digest"].is_null() && e["facts"]["start"] == "not_started"
        && settlement(&e["facts"], &json!([]), None)? == "cancelled_not_started",
        "invalid_transition")?;
    for stream in ["stdout", "stderr"] {
        require(e[stream]["retained_bytes"] == 0
            && e[stream]["digest"] == climax_contracts::canonical::raw_digest(b""), "binding_mismatch")?;
    }
    Ok(())
}
pub fn retry_attempt(
    f: &Value,
    classification: &str,
    absence_verified: bool,
    retry_authorized: bool,
    original_owner: &Value,
    requested_owner: &Value,
) -> Result<&'static str> {
    validate(f, "facts")?;
    validate(original_owner, "owner")?;
    validate(requested_owner, "owner")?;
    require(
        ["one_shot", "native_idempotent", "query_before_retry"].contains(&classification),
        "schema_invalid",
    )?;
    require(original_owner == requested_owner, "foreign_owner")?;
    if f["start"] != "not_started" {
        require(
            classification != "one_shot" && absence_verified && !f["absence_proof"].is_null(),
            "outcome_unknown",
        )?;
    }
    require(absence_verified && retry_authorized, "authority_denied")?;
    Ok("new_attempt_requires_new_t1")
}
pub fn delegation_decision(
    d: &Value,
    plan: &Value,
    now_ms: i64,
    verified: bool,
    active_issuer: &str,
    active_epoch: &str,
) -> Result<&'static str> {
    validate(d, "delegation")?;
    validate(plan, "plan")?;
    validate(&json!(now_ms), "uint")?;
    let a = &plan["authority"];
    let id = &plan["identity"];
    require(
        verified && a["membership_mode"] == "coordinated",
        "authority_denied",
    )?;
    require(
        d["issuer"] == active_issuer
            && a["membership_authority"] == active_issuer
            && d["membership_epoch"] == active_epoch
            && id["membership_generation"] == active_epoch,
        "stale_identity",
    )?;
    require(
        d["audience"] == id["broker"]["ref"]
            && d["host_ref"] == id["host_ref"]
            && d["host_generation"] == id["host_generation"],
        "binding_mismatch",
    )?;
    require(
        d["principal"] == id["principal"]
            && d["child_operation"] == plan["operation_id"]
            && d["plan_digest"] == digest("plan", plan)?,
        "binding_mismatch",
    )?;
    let skew = num(&a["max_clock_skew_ms"]);
    let life = num(&d["expires_ms"]) - num(&d["not_before_ms"]);
    require(
        num(&d["not_before_ms"]) <= now_ms - skew
            && now_ms + skew < num(&d["expires_ms"])
            && life > 0
            && life <= num(&a["max_grant_lifetime_ms"]),
        "authority_denied",
    )?;
    within(&plan["bounds"], &d["ceiling"])?;
    Ok("host_local_checks_required")
}
pub fn request_decision(
    envelope: &Value,
    principal: &Value,
    auth_verified: bool,
) -> Result<&'static str> {
    validate(envelope, "ingress-request")?;
    require(auth_verified, "authority_denied")?;
    let request = committed(&unhex(text(&envelope["request_hex"]))?)?;
    validate(&request, "public-request")?;
    validate(principal, "principal")?;
    require(
        *principal == request["retry"]["principal"]
            && *principal == request["target_identity"]["principal"],
        "authority_denied",
    )?;
    require(
        request["retry"]["request_contract"] == request["schema"],
        "unsupported_version",
    )?;
    require(
        envelope["route"]["host_ref"] == request["target_identity"]["host_ref"]
            && envelope["route"]["host_generation"]
                == request["target_identity"]["host_generation"],
        "binding_mismatch",
    )?;
    require(
        request["retry"]["scope"] == request["bounds"]["scope"],
        "binding_mismatch",
    )?;
    check_bounds(&request["bounds"])?;
    Ok("broker_resolution_required")
}
/// Commitment equality does not replace peer verification or physical evidence.
pub fn same_bytes(a: &Value, b: &[u8]) -> Result<bool> {
    Ok(canonical(a)? == b)
}

#[cfg(test)]
mod administrative_cancellation_tests {
    use super::*;
    #[test]
    fn only_native_physical_roles_can_attest_unconsumed_cancellation(){
        let mut e=json!({"schema":"climax.receipt/2","writer_role":"helper","consumption_digest":null,
            "facts":{"start":"not_started","exit":"not_applicable","output":"proven","truncated":false,
                "cleanup":"proven","residue":"none","publication":"not_applicable","semantic":"not_required",
                "cancel":"confirmed","absence_proof":"a".repeat(64),"transfer_receipt":null,"command_exit_codes":[]},
            "stdout":{"retained_bytes":0,"digest":climax_contracts::canonical::raw_digest(b"")},
            "stderr":{"retained_bytes":0,"digest":climax_contracts::canonical::raw_digest(b"")}});
        assert!(unconsumed_cancellation(&e).is_ok());
        e["writer_role"]=json!("supervisor");assert!(unconsumed_cancellation(&e).is_ok());
        e["writer_role"]=json!("broker");assert!(unconsumed_cancellation(&e).is_err());
        e["writer_role"]=json!("helper");e["schema"]=json!("climax.receipt/1");assert!(unconsumed_cancellation(&e).is_err());
        e["schema"]=json!("climax.receipt/2");e["stdout"]["retained_bytes"]=json!(1);assert!(unconsumed_cancellation(&e).is_err());
    }
}
