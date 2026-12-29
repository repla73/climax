//! Durable owner-wide absence fences before the broker issues any T1.
//!
//! A preparation error is not absence evidence. Only this authenticated helper
//! entrance, while holding its exclusive journal writer lease, can prove that
//! no attempt exists and prevent a delayed dispatch for the exact owner.
use super::*;

#[derive(Clone)]
pub(super) struct Fence {
    pub(super) plan: Record,
    pub(super) t0: Record,
    proof: Value,
}

pub(super) fn owner_key(owner: &Value) -> Result<String> {
    schema::validate(owner, "owner")?;
    Ok(raw_digest(&canonical(owner)?))
}

pub(super) fn bind_records(plan: &Record, t0: &Record) -> Result<()> {
    need(plan.definition() == "plan" && t0.definition() == "t0", "admin_prestart_request")?;
    let p = plan.value();
    let z = t0.value();
    need(p["schema"] == "climax.plan/2" && z["schema"] == "climax.t0/2"
        && z["plan_digest"] == n::digest_v2("plan", p)?
        && z["retry_slot"] == climax_contracts::migration::slot(&p["retry"])?
        && z["request_fingerprint"] == p["request_fingerprint"], "admin_binding")?;
    for field in ["owner", "identity", "invocation_digest"] {
        need(z[field] == p[field], "admin_binding")?;
    }
    Ok(())
}

pub(super) fn bind_installation(installation: &Installation, plan: &Record, handles: &[ProtectedHandle]) -> Result<()> {
    let p = plan.value();
    let installed = installation.value();
    for role in ["broker", "helper"] {
        need(stable_component(&p["components"][role]) == stable_component(&installed[role]),
            "admin_component_pin")?;
    }
    for field in ["host_ref", "host_generation", "run_as", "profile"] {
        need(p["identity"][field] == installed["identity"][field], "admin_identity_pin")?;
    }
    // Disabling or narrowing fresh-start authority must not prevent settling a
    // reservation. Stable target/store identity still cannot be substituted.
    need(p["identity"]["workspace"].is_null()
        && p["bounds"]["native_privilege"] == "host_root"
        && p["bounds"]["trust"] == "trusted_host"
        && p["bounds"]["scope"] == json!({"kind":"host","host_ref":installed["identity"]["host_ref"]})
        && p["invocation"]["cwd"] == installed["target"]["cwd"]
        && p["bounds"]["lifetime"]["kind"] == "bounded"
        && p["authority"]["evidence_kind"] == "online"
        && p["invocation"]["ambient_environment"] == false
        && p["invocation"]["commands"].as_array().is_some_and(|v| !v.is_empty() && v.len() <= 16),
        "admin_bounds")?;
    az::check_invocation(&p["invocation"])?;
    let declared = crate::verify::expected_handles(&p["invocation"])?;
    verify_handles(&json!({"sealed_handles":declared}), &p["invocation"], handles)
}

/// Public proof is constant-sized with respect to retained plan/T0 bytes. The
/// protected journal keeps the full records; echoing them again (and then as hex)
/// could make a valid pre-T1 plan impossible to retrieve within the frame bound.
pub(super) fn request_commitment(plan: &[u8], t0: &[u8], reason: &Value) -> Value {
    json!({"plan_bytes_digest":raw_digest(plan),"t0_bytes_digest":raw_digest(t0),"reason_digest":reason})
}

pub(super) fn apply(state: &mut State, event: &Value, sequence: u64) -> Result<()> {
    keys(event, &["kind", "plan_hex", "t0_hex", "reason_digest", "now_ms"])?;
    need(event["kind"] == "prestart_fence", "admin_history")?;
    let plan = rec_hex(event, "plan_hex", "plan")?;
    let t0 = rec_hex(event, "t0_hex", "t0")?;
    bind_records(&plan, &t0)?;
    schema::validate(&event["reason_digest"], "digest")?;
    let p = plan.value();
    let key = owner_key(&p["owner"])?;
    if let Some(reserved)=state.reservations.get(&key) {
        need(reserved.plan.original_bytes()==plan.original_bytes()
            && reserved.t0.original_bytes()==t0.original_bytes(),"admin_reservation_conflict")?;
        need(canonical(event)?.len()<=reserved.transition_bytes,"admin_reservation_bounds")?;
        state.reservations.remove(&key);
    } else { need(state.row_count()<MAX_ATTEMPTS,"admin_prestart_conflict")?; }
    need(!state.prestarts.contains_key(&key)
        && state.attempts.values().all(|a| a.plan.value()["owner"] != p["owner"]),
        "admin_prestart_conflict")?;
    let now_ms = event["now_ms"].as_u64().ok_or("admin_clock")?;
    need(now_ms >= state.last_now_ms, "untrusted_time")?;
    need(!state.retired.get(&key).is_some_and(|until| *until>now_ms),"history_unavailable")?;
    state.last_now_ms = now_ms;
    let proof = json!({"schema":"climax.admin-prestart-fence/1",
        "request":request_commitment(plan.original_bytes(),t0.original_bytes(),&event["reason_digest"]),
        "writer":p["components"]["helper"],"owner":p["owner"],"plan_digest":n::digest_v2("plan",p)?,
        "t0_sequence":t0.value()["sequence"],"sequence":sequence,"observed_ms":now_ms,
        "no_consumption":true,"dispatch_fenced":true,"cleanup":"proven","residue":"none"});
    state.prestarts.insert(key, Fence { plan, t0, proof });
    Ok(())
}

impl Owner {
    /// Preparation is non-effecting, but it must not acknowledge a dispatchable
    /// owner after a durable prestart fence whose broker reply may have been lost.
    pub fn check_preparation(&self, plan: &Record, t0: &Record) -> Result<()> {
        bind_records(plan, t0)?;
        let owner = &plan.value()["owner"];
        need(!self.state.prestarts.contains_key(&owner_key(owner)?)
            && self.state.attempts.values().all(|a| a.plan.value()["owner"] != *owner),
            "admin_prestart_fenced")
    }

    /// Read-only recovery of an already durable fence. `None` means only that
    /// this journal has no retained prestart proof; it never establishes absence.
    pub fn status_prestart(&self, plan: &Record, t0: &Record,
        handles: &[ProtectedHandle]) -> Result<Option<Value>> {
        bind_records(plan, t0)?;
        bind_installation(&self.installation, plan, handles)?;
        let key = owner_key(&plan.value()["owner"])?;
        let Some(prior) = self.state.prestarts.get(&key) else { return Ok(None); };
        need(prior.plan.original_bytes() == plan.original_bytes()
            && prior.t0.original_bytes() == t0.original_bytes(), "admin_prestart_conflict")?;
        self.prestart_evidence(&key).map(Some)
    }

    /// This entrance accepts no permit and never manufactures a consumption or
    /// receipt. The authenticated broker alone establishes its own `no_t1_issued`
    /// fact; the helper establishes and durably fences physical dispatch absence.
    pub fn fence_prestart(&mut self, plan: &Record, t0: &Record,
        handles: &[ProtectedHandle], reason_digest: &str, now_ms: u64) -> Result<Value> {
        bind_records(plan, t0)?;
        bind_installation(&self.installation, plan, handles)?;
        schema::validate(&json!(reason_digest), "digest")?;
        let key = owner_key(&plan.value()["owner"])?;
        if let Some(prior) = self.state.prestarts.get(&key) {
            need(prior.plan.original_bytes() == plan.original_bytes()
                && prior.t0.original_bytes() == t0.original_bytes(), "admin_prestart_conflict")?;
            // Diagnostic reasons can change on a retry after a lost reply. The
            // original authenticated fence and sequence are never rewritten.
            return self.prestart_evidence(&key);
        }
        need(self.state.attempts.values().all(|a| a.plan.value()["owner"] != plan.value()["owner"]),
            "admin_prestart_conflict")?;
        self.append(json!({"kind":"prestart_fence","plan_hex":hex(plan.original_bytes()),
            "t0_hex":hex(t0.original_bytes()),"reason_digest":reason_digest,"now_ms":now_ms}))?;
        self.prestart_evidence(&key)
    }

    fn prestart_evidence(&self, key: &str) -> Result<Value> {
        let fence = &self.state.prestarts.get(key).ok_or("admin_absent_not_proof")?.proof;
        let raw = canonical(fence)?;
        Ok(json!({"schema":"climax.admin-prestart-evidence/1",
            "owner":fence["owner"],"plan_digest":fence["plan_digest"],"t0_sequence":fence["t0_sequence"],
            "fence":fence,"fence_hex":hex(&raw),
            "fence_tag_hex":hex(&mac(&self.key,b"climax.admin.helper-prestart/1\0",&raw)),
            "floor":self.floor().value(),"terminal":false}))
    }
}
