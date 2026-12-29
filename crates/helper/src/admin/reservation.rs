//! Logical admission credit only. SQLite/full-device/checkpoint errors remain
//! unknown; this protocol does not reserve physical pages or successful writes.
use super::*;

pub const CAPABILITY: &str = "broker.admin-reservation/1";

#[derive(Clone)]
pub(super) struct Reservation {
    pub plan: Record,
    pub t0: Record,
    pub attempt: String,
    pub nonce: String,
    pub transition_bytes: usize,
}
impl Reservation {
    fn matches(&self, plan: &Record, t0: &Record, attempt: &str, nonce: &str) -> bool {
        self.plan.original_bytes() == plan.original_bytes()
            && self.t0.original_bytes() == t0.original_bytes()
            && self.attempt == attempt && self.nonce == nonce
    }
    pub(super) fn binds(&self, a: &Attempt) -> Result<()> {
        need(self.matches(&a.plan, &a.t0, string(&a.permit.value()["attempt_id"])?,
            string(&a.permit.value()["nonce"])?), "admin_reservation_conflict")
    }
}

// Bound a legal canonical journal transition, including its outer hex field.
// This is the existing canonical string limit, not a caller-supplied estimate
// or a promise that an oversized future transport/record will be accepted.
pub(super) fn transition_bytes(plan: &Record, t0: &Record) -> Result<usize> {
    let schema: Value = serde_json::from_slice(include_bytes!("../../../../schemas/climax/v1/contracts.schema.json"))?;
    let uint_max = schema["$defs"]["uint"]["maximum"].as_u64().ok_or("admin_schema")?;
    let consume = json!({"kind":"consume",
        "authorization_hex":"0".repeat(climax_contracts::canonical::MAX_STRING),
        "t0_hex":hex(t0.original_bytes()),"now_ms":uint_max});
    let close = json!({"kind":"prestart_fence","plan_hex":hex(plan.original_bytes()),
        "t0_hex":hex(t0.original_bytes()),"reason_digest":"0".repeat(64),"now_ms":uint_max});
    Ok(canonical(&consume)?.len().max(canonical(&close)?.len()))
}

pub(super) fn apply(state: &mut State, event: &Value) -> Result<()> {
    keys(event, &["kind","semantics","plan_hex","t0_hex","attempt_id","nonce","transition_bytes","now_ms"])?;
    need(event["semantics"] == CAPABILITY, "admin_reservation_semantics")?;
    let plan = rec_hex(event,"plan_hex","plan")?;
    let t0 = rec_hex(event,"t0_hex","t0")?;
    prestart::bind_records(&plan,&t0)?;
    let attempt = string(&event["attempt_id"])?;
    let nonce = string(&event["nonce"])?;
    schema::validate(&event["attempt_id"],"id")?;
    schema::validate(&event["nonce"],"id")?;
    let key = prestart::owner_key(&plan.value()["owner"])?;
    need(state.row_count() < MAX_ATTEMPTS && !state.reservations.contains_key(&key)
        && !state.prestarts.contains_key(&key)
        && state.attempts.values().all(|a| a.plan.value()["owner"] != plan.value()["owner"]
            && a.permit.value()["attempt_id"] != attempt)
        && !state.nonces.contains(nonce)
        && state.reservations.values().all(|r| r.attempt != attempt && r.nonce != nonce),
        "admin_reservation_conflict")?;
    let bound = transition_bytes(&plan,&t0)?;
    need(event["transition_bytes"].as_u64() == Some(bound as u64)
        && bound <= store::MAX_EVENT_BYTES, "admin_reservation_bounds")?;
    let now = event["now_ms"].as_u64().ok_or("admin_clock")?;
    need(now >= state.last_now_ms,"untrusted_time")?;
    need(!state.retired.get(&key).is_some_and(|until| *until>now),"history_unavailable")?;
    state.last_now_ms = now;
    state.reservation_semantics = true;
    state.reservations.insert(key,Reservation {plan,t0,attempt:attempt.into(),nonce:nonce.into(),transition_bytes:bound});
    Ok(())
}

impl Owner {
    /// The authenticated helper returns a logical refusal only before touching
    /// storage. An append/checkpoint error is Err, never a refusal or absence.
    pub fn reserve_admission(&mut self, plan: &Record, t0: &Record, handles: &[ProtectedHandle],
        attempt: &str, nonce: &str, now_ms: u64) -> Result<Value> {
        prestart::bind_records(plan,t0)?;
        prestart::bind_installation(&self.installation,plan,handles)?;
        schema::validate(&json!(attempt),"id")?;
        schema::validate(&json!(nonce),"id")?;
        need(!self.checkpoint_poisoned && !self.store.is_poisoned()
            && (cfg!(test) || self.checkpoint.is_some()),"admin_checkpoint_pending")?;
        let key = prestart::owner_key(&plan.value()["owner"])?;
        if let Some(prior) = self.state.reservations.get(&key) {
            need(prior.matches(plan,t0,attempt,nonce),"admin_reservation_conflict")?;
            return self.reservation_reply(plan,t0,attempt,nonce,"reserved");
        }
        self.check_preparation(plan,t0)?;
        self.installation.validate_plan(plan.value())?;
        need(now_ms >= self.state.last_now_ms,"untrusted_time")?;
        need(now_ms < retention::expiry(plan)? && !self.retired_owner(&plan.value()["owner"],now_ms)?,
            "history_unavailable")?;
        let bound = transition_bytes(plan,t0)?;
        need(bound <= store::MAX_EVENT_BYTES,"admin_reservation_bounds")?;
        if self.state.row_count() >= MAX_ATTEMPTS
            || self.state.event_count + self.state.reservations.len() as u64 + 2 > store::MAX_EVENTS {
            return self.reservation_reply(plan,t0,attempt,nonce,"refused");
        }
        self.append(json!({"kind":"reserve","semantics":CAPABILITY,"plan_hex":hex(plan.original_bytes()),
            "t0_hex":hex(t0.original_bytes()),"attempt_id":attempt,"nonce":nonce,
            "transition_bytes":bound,"now_ms":now_ms}))?;
        self.reservation_reply(plan,t0,attempt,nonce,"reserved")
    }
    fn reservation_reply(&self, plan: &Record, t0: &Record, attempt: &str, nonce: &str, status: &str) -> Result<Value> {
        Ok(json!({"schema":"climax.admin-reservation/1","capability":CAPABILITY,"owner":plan.value()["owner"],
            "plan_digest":n::digest_v2("plan",plan.value())?,"plan_bytes_digest":raw_digest(plan.original_bytes()),
            "t0_bytes_digest":raw_digest(t0.original_bytes()),"attempt_id":attempt,"nonce":nonce,
            "status":status,"floor":self.floor().value(),"terminal":false}))
    }
}
