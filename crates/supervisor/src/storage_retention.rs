//! Protected physical checkpoints. Retained events preserve exact sequence
//! numbers and native proofs. The independent floor authenticates the image.
use super::*;
use climax_contracts::{canonical::unhex, wire};
use std::{collections::{BTreeMap, BTreeSet}, sync::Arc};

pub(super) const PREFIX: &[u8] = b"climax.supervisor-checkpoint/1\0";
pub(super) const CAPABILITY: &str = "supervisor.retained-checkpoint/1";
pub(super) const FENCED_PREFIX: &[u8] = b"climax.supervisor-checkpoint/2\0";
pub(crate) const FENCED_CAPABILITY: &str = "supervisor.fenced-retirement/2";
pub(super) const MAX_IMAGE: usize = 24 * 1024 * 1024;
const MAX_RETIRED_NONCES: usize = 512;
type Events = Vec<(u64, Arc<Value>)>;
type Nonces = BTreeMap<String, i64>;

fn owner(value: &Value) -> Result<String> {
    crate::recovery::owner_key(value)
}

fn checked_text(value: &Value) -> Result<&str> {
    value.as_str().ok_or("schema_invalid".into())
}

fn owners(state: &State) -> Result<BTreeSet<String>> {
    let mut result: BTreeSet<_> = state.prestarts.keys().cloned().collect();
    for attempt in state.attempts.values() {
        result.insert(owner(&attempt.plan.value()["owner"])?);
    }
    Ok(result)
}

fn plan_owner(value: &Value) -> Result<String> {
    let plan = wire::decode(&unhex(checked_text(value)?)?, "plan", true)?;
    owner(&plan.value()["owner"])
}

fn add_nonce(nonces: &mut Nonces, permit: &Value) -> Result<()> {
    let expires = permit["expires_ms"].as_i64().ok_or("schema_invalid")?;
    let key = raw_digest(checked_text(&permit["nonce"])?.as_bytes());
    nonces.entry(key).and_modify(|old| *old = (*old).max(expires)).or_insert(expires);
    Ok(())
}

fn event_owner(event: &Value, attempts: &BTreeMap<&str, String>) -> Result<Option<String>> {
    let key = match checked_text(&event["kind"])? {
        "prepare" => plan_owner(&event["plan_hex"])?,
        "m06_fence" | "principal_exclusion" => plan_owner(&event["fence_request"]["plan_hex"])?,
        "control" => {
            let request = wire::decode(checked_text(&event["request"])?.as_bytes(), "supervisor-request", false)?;
            owner(&request.value()["owner"])?
        }
        "reconcile" if event.get("key").is_none() => return Ok(None),
        _ => attempts.get(checked_text(&event["key"])?).ok_or("quarantined_history")?.clone(),
    };
    Ok(Some(key))
}

pub(super) fn result_bytes(state: &State, original: &Value) -> Result<usize> {
    let original = owner(original)?;
    let attempts = state.attempts.iter().map(|(key, attempt)| {
        Ok((key.as_str(), owner(&attempt.plan.value()["owner"])?))
    }).collect::<Result<BTreeMap<_,_>>>()?;
    let mut bytes = 0usize;
    for (sequence, event) in &state.journal {
        if event_owner(event, &attempts)?.as_ref() == Some(&original) {
            bytes = bytes.checked_add(serde_json::to_vec(&json!([sequence,event.as_ref()])).map_err(err)?.len()+1)
                .ok_or("bounds_exceeded")?;
        }
    }
    Ok(bytes)
}

fn receiptless_fence(attempt: &crate::model::Attempt, proof: Option<&Arc<Value>>) -> bool {
    let Some(fence) = proof else { return false; };
    let request = &fence["request"];
    attempt.state == "destroyed" && attempt.receipt.is_none() && attempt.update_quiescent()
        && fence["owner"] == attempt.plan.value()["owner"]
        && fence["writer"] == attempt.plan.value()["components"]["supervisor"]
        && fence["dispatch_fenced"] == true && fence["no_consumption"] == true
        && fence["cleanup"] == "proven" && fence["residue"] == "none"
        && request["kind"] == "prestart" && request["permit_hex"].is_null()
        && request["plan_hex"] == climax_contracts::canonical::hex(attempt.plan.original_bytes())
        && request["t0_hex"] == climax_contracts::canonical::hex(attempt.t0.original_bytes())
}

fn projected(state: &State, remove: &BTreeSet<String>, now: i64, fenced: bool)
    -> Result<(i64, Nonces, Events)> {
    let known = owners(state)?;
    need(remove.is_subset(&known), "history_unavailable")?;
    let mut expiry_floor = state.retired_expiry_ms;
    let mut nonces = state.retired_nonces.clone();
    let mut attempt_owners = BTreeMap::new();
    for (key, attempt) in &state.attempts {
        let original = owner(&attempt.plan.value()["owner"])?;
        if remove.contains(&original) {
            // A prepared attempt can still accept an in-flight permit. A
            // successful native fence destroys that attempt before retirement.
            need(attempt.physical_cleanup_proven()
                || (fenced && receiptless_fence(attempt, state.prestarts.get(&original))), "retention_active")?;
            if let Some(permit) = &attempt.permit {
                add_nonce(&mut nonces, permit.value())?;
            }
        }
        attempt_owners.insert(key.as_str(), original);
    }
    for proof in state.fences.values().chain(state.prestarts.values()) {
        if remove.contains(&owner(&proof["owner"])?) && !proof["request"]["permit_hex"].is_null() {
            let permit = wire::decode(&unhex(checked_text(&proof["request"]["permit_hex"])?)?, "t1", true)?;
            add_nonce(&mut nonces, permit.value())?;
        }
    }
    nonces.retain(|_, expires| {
        if *expires <= now {
            expiry_floor = expiry_floor.max(*expires);
            false
        } else { true }
    });
    need(!remove.is_empty() || nonces != state.retired_nonces, "history_unavailable")?;
    need(nonces.len() <= MAX_RETIRED_NONCES, "retention_permit_live")?;
    let mut keep = Vec::new();
    for (seq, event) in &state.journal {
        let remove_event = match event_owner(event, &attempt_owners)? {
            Some(key) => remove.contains(&key) && !(fenced && matches!(event["kind"].as_str(), Some("m06_fence" | "principal_exclusion"))
                && event["fence_request"]["kind"] == "prestart" && event["fence_request"]["permit_hex"].is_null()),
            None => keep.is_empty(),
        };
        if !remove_event {
            keep.push((*seq, Arc::clone(event)));
        }
    }
    Ok((expiry_floor, nonces, keep))
}

pub(super) fn prepare(state: &State, remove: &BTreeSet<String>, now: i64, fenced: bool) -> Result<Vec<u8>> {
    need(fenced || !state.fenced_checkpoint, "incompatible_writer")?;
    let (expiry_floor, nonces, events) = projected(state, remove, now, fenced)?;
    let rows = events.iter().map(|(seq, event)| json!([seq, event.as_ref()])).collect::<Vec<_>>();
    let (prefix, tuple) = if fenced {
        (FENCED_PREFIX, json!([now, expiry_floor, nonces, rows, remove]))
    } else {
        (PREFIX, json!([now, expiry_floor, nonces, rows]))
    };
    let body = serde_json::to_vec(&tuple).map_err(err)?;
    need(body.len() <= MAX_IMAGE - PREFIX.len(), "bounds_exceeded")?;
    let mut bytes = Vec::with_capacity(PREFIX.len() + body.len());
    bytes.extend_from_slice(prefix);
    bytes.extend_from_slice(&body);
    Ok(bytes)
}

pub(super) fn restore(
    raw: &[u8], sequence: u64, context: &SyntheticContext, parent: Option<&State>,
    required: &mut BTreeSet<String>,
) -> Result<State> {
    need(raw.len() <= MAX_IMAGE, "bounds_exceeded")?;
    let fenced = raw.starts_with(FENCED_PREFIX);
    let body = raw.strip_prefix(if fenced { FENCED_PREFIX } else { PREFIX }).ok_or("quarantined_history")?;
    let image: Value = serde_json::from_slice(body).map_err(|_| "quarantined_history")?;
    need(serde_json::to_vec(&image).map_err(err)? == body
        && image.as_array().is_some_and(|tuple| tuple.len() == if fenced { 5 } else { 4 }), "quarantined_history")?;
    let now = image[0].as_i64().filter(|ms| *ms >= 0).ok_or("quarantined_history")?;
    let expiry_floor = image[1].as_i64().filter(|ms| *ms >= 0).ok_or("quarantined_history")?;
    let nonces: Nonces = serde_json::from_value(image[2].clone()).map_err(|_| "quarantined_history")?;
    need(nonces.len() <= MAX_RETIRED_NONCES, "bounds_exceeded")?;
    for (key, expires) in &nonces {
        climax_contracts::schema::validate(&json!(key), "digest")?;
        need(*expires > now, "quarantined_history")?;
    }
    let rows = image[3].as_array().ok_or("quarantined_history")?;
    need(rows.len() < MAX_ROWS as usize, "bounds_exceeded")?;
    let mut state = State::default();
    for row in rows {
        need(row.as_array().is_some_and(|tuple| tuple.len() == 2), "quarantined_history")?;
        let seq = row[0].as_u64().filter(|seq| *seq > state.sequence && *seq < sequence)
            .ok_or("quarantined_history")?;
        let event = &row[1];
        canonical(event)?;
        required.extend(crate::model::event_capabilities(event)?);
        // Checkpointed events keep their original native receipt identities.
        // Gaps contain only records discarded under a previously held floor.
        state.sequence = seq - 1;
        state.apply(seq, event, context)?;
        state.journal.push((seq, Arc::new(event.clone())));
    }
    let selected = if fenced {
        let ids: BTreeSet<String> = serde_json::from_value(image[4].clone()).map_err(|_| "quarantined_history")?;
        need(ids.len() <= crate::model::MAX_ATTEMPTS && json!(ids) == image[4], "quarantined_history")?;
        for id in &ids { wire::validate(&json!(id), "digest")?; }
        required.insert(FENCED_CAPABILITY.into());
        Some(ids)
    } else { None };
    if let Some(parent) = parent {
        need(fenced || !parent.fenced_checkpoint, "quarantined_history")?;
        let removed = match selected {
            Some(ids) => ids,
            None => owners(parent)?.difference(&owners(&state)?).cloned().collect(),
        };
        let (expected_floor, expected_nonces, expected_rows) = projected(parent, &removed, now, fenced)?;
        need(expiry_floor == expected_floor && nonces == expected_nonces && state.journal == expected_rows,
            "quarantined_history")?;
    }
    required.insert(CAPABILITY.into());
    state.fenced_checkpoint = fenced;
    state.sequence = sequence;
    state.checkpoint_sequence = sequence;
    state.retired_expiry_ms = expiry_floor;
    state.retired_nonces = nonces;
    Ok(state)
}
