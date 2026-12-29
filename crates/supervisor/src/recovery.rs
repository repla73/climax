//! M06 original-store fences. A prepared, never-consumed attempt can be retired;
//! consumed/lost-handle attempts never become absence through this seam.
use crate::{
    Result, decisions as d,
    model::{MAX_ATTEMPTS, State, SyntheticContext, key, keys},
    need,
};
use climax_contracts::{
    canonical::{canonical, raw_digest, unhex},
    schema::Record,
    wire::{digest, validate},
};
use serde_json::{Value, json};
use std::sync::Arc;

pub(crate) fn owner_key(owner: &Value) -> Result<String> {
    Ok(raw_digest(&canonical(owner)?))
}

// Exact accepted M06 digest values, retained locally so shared recovery remains
// platform-neutral while the M06 transport implementation stays Linux-only.
fn absence_query() -> String {
    raw_digest(b"Climax M06 original prepared attempt + durable fence query v1")
}
fn absence_predicate() -> String {
    raw_digest(b"Climax M06 unconsumed original attempt permanently fenced v1")
}

pub(crate) fn apply(
    state: &mut State,
    seq: u64,
    event: &Value,
    ctx: &SyntheticContext,
) -> Result<()> {
    keys(event, &["kind", "fence_request", "now_ms"])?;
    let excluded = event["kind"] == "principal_exclusion";
    let q = &event["fence_request"];
    keys(
        q,
        &[
            "schema",
            "sender",
            "recipient",
            "kind",
            "plan_hex",
            "t0_hex",
            "permit_hex",
            "attempt_id",
            "disposition",
            "reason_digest",
            "query_contract",
            "absent_predicate",
        ],
    )?;
    need(
        q["schema"]
            == if ctx.online() {
                "climax.local-fence-request/2"
            } else {
                "climax.local-fence-request/1"
            }
            && q["sender"] == *ctx.peer()
            && q["recipient"] == *ctx.writer(),
        "binding_mismatch",
    )?;
    let strv = |v: &Value| -> Result<String> { Ok(v.as_str().ok_or("schema_invalid")?.into()) };
    let plan = climax_contracts::wire::decode(&unhex(&strv(&q["plan_hex"])?)?, "plan", true)?;
    let t0 = climax_contracts::wire::decode(&unhex(&strv(&q["t0_hex"])?)?, "t0", true)?;
    need(ctx.bind_fence(&plan, &t0, q)? == excluded, "binding_mismatch")?;
    validate(&q["attempt_id"], "id")?;
    validate(&q["reason_digest"], "digest")?;
    validate(&event["now_ms"], "uint")?;
    let p = plan.value();
    let owner = owner_key(&p["owner"])?;
    let k = key(&p["owner"], &strv(&q["attempt_id"])?)?;
    let mut retired_nonce = None;
    let retry = q["kind"] == "retry";
    let issued_cancel = !retry && !q["permit_hex"].is_null();
    need(retry || q["kind"] == "prestart", "schema_invalid")?;
    need(!state.prestarts.contains_key(&owner), "invalid_transition")?;
    for a in state
        .attempts
        .values()
        .filter(|a| a.plan.value()["owner"] == p["owner"])
    {
        // Exclusion only covers an owner that never reached preparation.
        need(!excluded, "outcome_unknown")?;
        need(a.plan == plan && a.t0 == t0, "binding_mismatch")?;
        need(
            a.permit.is_none()
                && a.consumption.is_none()
                && a.receipt.is_none()
                && a.native.is_none()
                && a.command_exits.is_empty()
                && a.stdout.is_empty()
                && a.stderr.is_empty()
                && a.batches.is_empty()
                && !a.truncated
                && !a.recovery_unknown,
            "outcome_unknown",
        )?;
    }
    if retry || issued_cancel {
        let a = state.attempt(&k)?;
        need(
            a.state == "prepared" && (issued_cancel || !a.cancelled) && !state.fences.contains_key(&k),
            "outcome_unknown",
        )?;
        let permit = climax_contracts::wire::decode(&unhex(&strv(&q["permit_hex"])?)?, "t1", true)?;
        d::bind_permit(t0.value(), permit.value(), p)?;
        need(
            permit.value()["attempt_id"] == q["attempt_id"],
            "binding_mismatch",
        )?;
        let nonce = strv(&permit.value()["nonce"])?;
        need(
            !state.nonces.contains(&nonce) && !state.fenced_nonces.contains(&nonce),
            "invalid_transition",
        )?;
        retired_nonce = Some(nonce);
    }
    if retry {
        need(q["disposition"].is_null(), "schema_invalid")?;
        let permit = climax_contracts::wire::decode(&unhex(&strv(&q["permit_hex"])?)?, "t1", true)?;
        let now = event["now_ms"].as_i64().ok_or("schema_invalid")?;
        need(
            now - d::num(&p["authority"]["max_clock_skew_ms"])
                >= d::num(&permit.value()["expires_ms"]),
            "outcome_unknown",
        )?;
        let r = &p["bounds"]["recovery"];
        need(
            r["classification"] == "query_before_retry"
                && r["query_contract"] == absence_query()
                && r["absent_predicate"] == absence_predicate()
                && q["query_contract"] == r["query_contract"]
                && q["absent_predicate"] == r["absent_predicate"],
            "authority_denied",
        )?;
    } else {
        need(state.prestarts.len() < MAX_ATTEMPTS, "bounds_exceeded")?;
        need(
            (!issued_cancel || (ctx.online() && p["schema"] == "climax.plan/2"
                && q["disposition"] == "cancelled_before_start"))
                && q["query_contract"].is_null()
                && q["absent_predicate"].is_null()
                && (q["disposition"] == "preparation_failed"
                    || q["disposition"] == "cancelled_before_start"),
            "schema_invalid",
        )?;
    }
    let proof = json!({"schema":if ctx.online(){"climax.local-fence/2"}else{"climax.local-fence/1"},"request":q,"writer":ctx.writer(),"owner":p["owner"],"plan_digest":digest("plan",p)?,"t0_sequence":t0.value()["sequence"],"sequence":seq,"observed_ms":event["now_ms"],"no_consumption":true,"dispatch_fenced":true,"cleanup":"proven","residue":"none"});
    // Commit a permanent original-owner/attempt fence before returning positive
    // evidence. No consumed permission, receipt or physical observation is erased.
    for (ak, a) in &mut state.attempts {
        if a.plan.value()["owner"] == p["owner"] && (!retry || *ak == k) {
            let a = Arc::make_mut(a);
            a.state = "destroyed".into();
            a.cancelled = true;
            if issued_cancel && *ak == k {
                // T1 exists at the broker, but this writer never consumed it.
                // The same journal commit excludes late dispatch and records
                // positive absence; it never fabricates a consumption or exit.
                let facts = json!({"start":"not_started","exit":"not_applicable","output":"proven",
                    "truncated":false,"cleanup":"proven","residue":"none","publication":"not_applicable",
                    "semantic":"not_required","cancel":"confirmed","absence_proof":raw_digest(&canonical(&proof)?),"transfer_receipt":null});
                a.receipt = Some(a.make_receipt(seq * 4, facts, ctx.writer())?);
            }
        }
    }
    if let Some(nonce) = retired_nonce {
        state.fenced_nonces.insert(nonce);
    }
    if retry {
        state.fences.insert(k, Arc::new(proof));
    } else {
        state.prestarts.insert(owner, Arc::new(proof));
    }
    Ok(())
}

pub(crate) fn allow_prepare(state: &State, plan: &Record, t0: &Record) -> Result<()> {
    need(
        !state
            .prestarts
            .contains_key(&owner_key(&plan.value()["owner"])?),
        "invalid_transition",
    )?;
    for (k, a) in &state.attempts {
        if a.plan.value()["owner"] == plan.value()["owner"] {
            need(
                a.plan == *plan
                    && a.t0 == *t0
                    && state.fences.contains_key(k)
                    && a.permit.is_none()
                    && a.state == "destroyed",
                "invalid_transition",
            )?;
        }
    }
    Ok(())
}
