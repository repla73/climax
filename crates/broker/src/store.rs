//! Atomic broker-state interface shared by the in-memory model, SQLite store,
//! and production durable wrapper with protected-floor publication.
use crate::{
    decisions::{self as d, require},
    plan::ResolvedPlan,
};
use climax_contracts::{
    Result,
    schema::{Record, validate},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn validate_policy_selection(value: &Value) -> Result<()> {
    let object = value.as_object().ok_or("quarantined")?;
    require(
        object.len() == 3
            && object.contains_key("schema")
            && object.contains_key("epoch")
            && object.contains_key("digest")
            && value["schema"] == "climax.policy-selection/1"
            && value["epoch"].as_u64().is_some(),
        "quarantined",
    )?;
    validate(&value["digest"], "digest")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub(crate) permit: Record,
    pub(crate) consumption: Option<Record>,
    pub(crate) receipt: Option<Record>,
    pub(crate) settlement: Option<Record>,
    pub(crate) recoveries: Vec<crate::plan::RecoveryProof>,
}
impl Attempt {
    pub fn permit(&self) -> &Record {
        &self.permit
    }
    pub fn consumption(&self) -> Option<&Record> {
        self.consumption.as_ref()
    }
    pub fn receipt(&self) -> Option<&Record> {
        self.receipt.as_ref()
    }
    pub fn settlement(&self) -> Option<&Record> {
        self.settlement.as_ref()
    }
    pub fn update_quiescent(&self) -> bool {
        self.settlement.as_ref().is_some_and(|s| {
            s.value()["terminal"] == true
                && s.value()["outcome"] != "outcome_unknown"
                && s.value()["facts"]["cleanup"] == "proven"
                && s.value()["facts"]["residue"] == "none"
        })
    }
    pub fn recovery(&self) -> Option<&crate::plan::RecoveryProof> {
        self.recoveries.last()
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operation {
    pub(crate) plan: ResolvedPlan,
    pub(crate) t0: Record,
    pub(crate) attempts: Vec<Attempt>,
    pub(crate) prestart: Option<Record>,
    pub(crate) settlement: Option<Record>,
    pub(crate) cancel_requested: bool,
    pub(crate) retry_actor: Option<String>,
}
impl Operation {
    pub fn plan(&self) -> &ResolvedPlan {
        &self.plan
    }
    pub fn t0(&self) -> &Record {
        &self.t0
    }
    pub fn attempts(&self) -> &[Attempt] {
        &self.attempts
    }
    pub fn prestart(&self) -> Option<&Record> {
        self.prestart.as_ref()
    }
    pub fn settlement(&self) -> Option<&Record> {
        self.settlement.as_ref()
    }
    pub fn cancel_requested(&self) -> bool {
        self.cancel_requested
    }
    pub fn terminal(&self) -> bool {
        self.settlement
            .as_ref()
            .is_some_and(|s| s.value()["terminal"] == true)
    }
    pub fn possible_start(&self) -> bool {
        !self.attempts.is_empty()
    }
    pub fn retry_actor(&self) -> Option<&str> {
        self.retry_actor.as_deref()
    }
    pub fn outcome(&self) -> &str {
        if let Some(s) = &self.settlement {
            d::text(&s.value()["outcome"])
        } else if self.possible_start() {
            "outcome_unknown"
        } else {
            "reserved"
        }
    }
    // A settled semantic outcome and a safely stopped physical owner have
    // different proof requirements. The original receipt and T2 are retained.
    pub(crate) fn launch_excluded(&self) -> bool {
        if self.attempts.is_empty() {
            return self.prestart.as_ref().zip(self.settlement.as_ref()).is_some_and(|(proof, t2)|
                proof.value()["no_t1_issued"] == true && proof.value()["dispatch_absent"] == true
                && proof.value()["facts"]["cleanup"] == "proven" && proof.value()["facts"]["residue"] == "none"
                && d::settle_decision(self.t0.value(), None, None, None, t2.value(),
                    self.plan.value(), Some(proof.value())).is_ok());
        }
        self.attempts.iter().all(|a| a.receipt.as_ref().zip(a.settlement.as_ref()).is_some_and(|(receipt, t2)| {
            let r = receipt.value();
            r["facts"]["cleanup"] == "proven" && r["facts"]["residue"] == "none"
                && (a.consumption.is_some() || d::unconsumed_cancellation(r).is_ok())
                && d::settle_decision(self.t0.value(), Some(a.permit.value()), a.consumption.as_ref().map(Record::value),
                    Some(r), t2.value(), self.plan.value(), None).is_ok()
        }))
    }
    pub(crate) fn holds_locks(&self) -> bool {
        !self.terminal()
            || self.settlement.as_ref().is_some_and(|s| {
                s.value()["facts"]["cleanup"] != "proven"
                    || !["none", "transferred"].contains(&d::text(&s.value()["facts"]["residue"]))
            })
    }

    pub(crate) fn result_disposable(&self) -> bool {
        if self.retry_actor.is_some() { return false; }
        let cleanup = |value: &Value| value["facts"]["cleanup"] == "proven"
            && value["facts"]["residue"] == "none";
        if let Some((_,earlier))=self.attempts.split_last()
            && earlier.iter().any(|attempt| !attempt.receipt.as_ref().is_some_and(|receipt|cleanup(receipt.value()))
                && (attempt.consumption.is_some() || attempt.recovery().is_none()))
        {
            return false;
        }
        if self.settlement.as_ref().is_some_and(|s| s.value()["terminal"] == true && cleanup(s.value())) {
            return true;
        }
        self.outcome() == "outcome_unknown" && self.attempts.last()
            .and_then(|attempt| attempt.receipt.as_ref())
            .is_some_and(|receipt| cleanup(receipt.value()))
    }
}
/// Logical atomic image shared by memory and durable stores. Private fields
/// change through domain transitions; storage implementations must preserve
/// their transaction and monotonic-history requirements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainState {
    pub(crate) revision: u64,
    pub(crate) sequence: i64,
    pub(crate) broker: Record,
    pub(crate) fence_complete: bool,
    pub(crate) policy_selection: Option<Value>,
    pub(crate) native_policy: Option<Value>,
    pub(crate) legacy_links: Vec<Value>,
    pub(crate) retry_aliases: BTreeMap<String, String>,
    pub(crate) claims: BTreeMap<String, Record>,
    pub(crate) operations: BTreeMap<String, Operation>,
    pub(crate) nonces: BTreeSet<String>,
    pub(crate) attempt_ids: BTreeSet<String>,
    pub(crate) output_collections: BTreeMap<String,Value>,
    pub(crate) diagnostics: BTreeMap<String,Value>,
}
impl DomainState {
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn broker(&self) -> &Record {
        &self.broker
    }
    pub fn fence_complete(&self) -> bool {
        self.fence_complete
    }
    pub fn policy_selection(&self) -> Option<&Value> {
        self.policy_selection.as_ref()
    }
    pub(crate) fn select_policy(&mut self, epoch: u64, digest: &str) -> Result<()> {
        validate(&json!(digest), "digest")?;
        let next = json!({"schema":"climax.policy-selection/1","epoch":epoch,"digest":digest});
        validate_policy_selection(&next)?;
        match &self.policy_selection {
            None => self.policy_selection = Some(next),
            Some(old) if old == &next => {}
            Some(old) => {
                require(
                    epoch > old["epoch"].as_u64().ok_or("quarantined")?,
                    "stale_policy",
                )?;
                self.policy_selection = Some(next);
            }
        }
        Ok(())
    }
    pub fn native_policy(&self) -> Option<&Value> {
        self.native_policy.as_ref()
    }
    pub fn legacy_links(&self) -> &[Value] {
        &self.legacy_links
    }
    pub fn retry_aliases(&self) -> &BTreeMap<String, String> {
        &self.retry_aliases
    }
    pub fn claims(&self) -> &BTreeMap<String, Record> {
        &self.claims
    }
    pub(crate) fn execution_event_occupancy(&self) -> usize {
        self.output_collections.len()+self.operations.values().map(|operation| {
            1+usize::from(operation.prestart().is_some())+usize::from(operation.settlement().is_some())
                +operation.attempts().iter().map(|attempt| {
                    1+usize::from(attempt.consumption().is_some())+usize::from(attempt.receipt().is_some())
                        +usize::from(attempt.settlement().is_some())+attempt.recoveries.len()
                }).sum::<usize>()
        }).sum::<usize>()
    }
    pub(crate) fn control_after_retirement(&self) -> Result<Self> {
        // This is a new execution generation. Do not apply this projection
        // as an ordinary transaction against the original selected database.
        self.validate()?;
        let mut native_policy = self.native_policy.clone();
        if let Some(policy) = &mut native_policy {
            policy["evidence_owners"] = json!({});
            if let Some(results) = policy["results"].as_object_mut() {
                // Configuration receipts can still own a pending reviewed
                // policy change. Cancel receipts reference discarded work.
                results.retain(|_, row| row["result"].get("owner").is_none());
            }
        }
        let next = Self {
            revision: self.revision.checked_add(1).ok_or("bounds_exceeded")?,
            sequence: self.sequence,
            broker: self.broker.clone(),
            fence_complete: self.fence_complete,
            policy_selection: self.policy_selection.clone(),
            native_policy,
            legacy_links: self.legacy_links.clone(),
            retry_aliases: BTreeMap::new(),
            claims: BTreeMap::new(),
            operations: BTreeMap::new(),
            nonces: BTreeSet::new(),
            attempt_ids: BTreeSet::new(),
            output_collections: BTreeMap::new(),
            diagnostics: BTreeMap::new(),
        };
        next.validate()?;
        Ok(next)
    }
    // Called only inside the writer transaction, after original-claim lookup.
    pub(crate) fn require_physical_slot(&self, plan: &ResolvedPlan, original: Option<&Value>) -> Result<()> {
        let route = |p: &ResolvedPlan| if p.value()["components"]["helper"].is_null() { "supervisor" } else { "helper" };
        let selected = route(plan);
        let owner = &plan.value()["components"][selected];
        for op in self.operations.values() {
            if original == Some(&op.plan.value()["owner"]) || route(&op.plan) != selected { continue; }
            if crate::admin::same_physical_owner(owner, &op.plan.value()["components"][selected]) {
                require(op.launch_excluded(), "physical_owner_busy")?;
            }
        }
        Ok(())
    }
    pub(crate) fn physically_quiescent(&self) -> bool {
        self.operations.values().all(Operation::launch_excluded)
    }
    pub fn operations(&self) -> &BTreeMap<String, Operation> {
        &self.operations
    }
    /// Conservative ordinary-update proof; unfinished issued/consumed attempts
    /// stay busy even after their OS processes disappear.
    pub fn update_quiescent(&self) -> bool {
        self.operations.values().all(|op| op.attempts.iter().all(|a| a.update_quiescent()))
    }
    pub(crate) fn sequence(&mut self) -> Result<i64> {
        self.sequence = self
            .sequence
            .checked_add(1)
            .filter(|v| *v <= 9_007_199_254_740_991)
            .ok_or("bounds_exceeded")?;
        Ok(self.sequence)
    }
    pub(crate) fn operation(&self, owner: &Value) -> Result<&Operation> {
        validate(owner, "owner")?;
        let op = self.operations.get(d::text(&owner["operation_id"]));
        let op = match op {
            Some(op) => op,
            None if owner["broker_ref"]==self.broker.value()["ref"]
                && owner["broker_generation"]==self.broker.value()["generation"]
                && owner["store_uuid"]==self.broker.value()["store_uuid"]
                && owner["store_generation"]==self.broker.value()["store_generation"] => return Err("history_unavailable"),
            None => return Err("foreign_owner"),
        };
        require(op.plan.value()["owner"] == *owner, "foreign_owner")?;
        Ok(op)
    }
    pub(crate) fn diagnostic(&self, owner:&Value) -> Option<&Value> {
        let id=owner["operation_id"].as_str()?;
        self.diagnostics.get(id).filter(|value|value["owner"]==*owner)
    }

    pub(crate) fn control_diagnostic(&self, q: &Value) -> Option<&Value> {
        // Publishing the verified diagnostic precedes physical retirement.
        // Its reply may be lost while the original broker row is still here.
        // Never route a subsequent read back to a potentially retired attempt.
        let result = self.diagnostic(&q["owner"])?;
        if self.operations.contains_key(d::text(&q["owner"]["operation_id"]))
            && (!matches!(d::text(&q["action"]), "status" | "collect")
                || climax_contracts::native::home_release(q) || q.get("delivery_ack").is_some())
        {
            return None;
        }
        Some(result)
    }

    pub(crate) fn diagnostic_retry(&self, slot: &str, digest: &str) -> Result<Option<&Value>> {
        let mut matches = self.diagnostics.values().filter(|row| row["retry_slot"] == slot);
        let Some(result) = matches.next() else { return Ok(None) };
        require(matches.next().is_none(), "retry_unverifiable")?;
        require(result["request_digest"] == digest, "retry_conflict")?;
        Ok(Some(result))
    }

    pub(crate) fn operation_mut(&mut self, owner: &Value) -> Result<&mut Operation> {
        self.operation(owner)?;
        self.operations
            .get_mut(d::text(&owner["operation_id"]))
            .ok_or("foreign_owner")
    }

    /// Only a signed managed admission can pin a result. Existing policy
    /// publications carry the evidence-owner map forward across restarts.
    pub(crate) fn home_pending(&self, op: &Operation) -> bool {
        use climax_contracts::native as n;
        let plan = op.plan().value();
        if !plan["authority"]["evidence_id"].as_str().is_some_and(|id|id.starts_with(n::HOME_CALL))
            || n::home_call(&op.plan().request().value()["retry"]).is_none()
        {
            return false;
        }
        let id = format!("{}{}", n::HOME_RELEASE, op.plan().digest());
        !self.native_policy().is_some_and(|p| p["evidence_owners"][id] == plan["owner"])
    }

    /// The independent admission generation excludes delayed requests after
    /// this projection removes the original execution evidence.
    pub(crate) fn discard_result(&mut self, owner: &Value) -> Result<()> {
        let operation = self.operation(owner)?;
        require(operation.result_disposable() && !self.home_pending(operation), "retention_active")?;
        let id = d::text(&owner["operation_id"]).to_owned();
        let slot = d::text(&operation.t0.value()["retry_slot"]).to_owned();
        let permits = operation.attempts.iter().map(|attempt| (
            d::text(&attempt.permit.value()["attempt_id"]).to_owned(),
            d::text(&attempt.permit.value()["nonce"]).to_owned(),
        )).collect::<Vec<_>>();
        self.operations.remove(&id);
        self.claims.remove(&slot);
        self.retry_aliases.retain(|_, existing| existing != &slot);
        self.output_collections.retain(|_, row| row["owner"] != *owner);
        for (attempt, nonce) in permits {
            self.attempt_ids.remove(&attempt);
            self.nonces.remove(&nonce);
        }
        if let Some(policy) = &mut self.native_policy {
            policy["evidence_owners"].as_object_mut().ok_or("quarantined")?
                .retain(|_, original| *original != *owner);
            policy["results"].as_object_mut().ok_or("quarantined")?
                .retain(|_, record| record["result"]["owner"] != *owner);
        }
        self.validate()
    }

    pub(crate) fn validate_retained_successor(&self, next: &Self) -> Result<()> {
        let mut projected = self.clone();
        for (id, operation) in &self.operations {
            if !next.operations.contains_key(id) {
                projected.discard_result(&operation.plan.value()["owner"])?;
            }
        }
        projected.diagnostics.retain(|id,_|next.diagnostics.contains_key(id));
        for (id,result) in &next.diagnostics {
            if !self.diagnostics.contains_key(id) {
                let original=self.operations.get(id).ok_or("invalid_retention_transition")?;
                let output=result["output"].as_array().ok_or("retention_output")?.clone();
                require(crate::execution_diagnostic::project(original,output)?==*result,
                    "invalid_retention_transition")?;
                projected.diagnostics.insert(id.clone(),result.clone());
            }
        }
        require(projected == *next && projected != *self, "invalid_retention_transition")?;
        next.validate()
    }
    /// Validate a candidate against its current parent and its own invariants.
    /// Memory and SQLite transactions apply this check; callbacks cannot restore
    /// prior truth.
    pub fn validate_successor(&self, next: &Self) -> Result<()> {
        require(
            next.revision == self.revision
                && next.sequence >= self.sequence
                && next.broker == self.broker
                && next.diagnostics == self.diagnostics
                && next.fence_complete == self.fence_complete,
            "invalid_transition",
        )?;
        match (&self.policy_selection, &next.policy_selection) {
            (None, None) => {}
            (None, Some(value)) => validate_policy_selection(value)?,
            (Some(old), Some(value)) => {
                validate_policy_selection(value)?;
                require(
                    value == old
                        || value["epoch"].as_u64().ok_or("quarantined")?
                            > old["epoch"].as_u64().ok_or("quarantined")?,
                    "invalid_transition",
                )?;
            }
            (Some(_), None) => return Err("invalid_transition"),
        }
        crate::host_admin::successor(self.native_policy.as_ref(), next.native_policy.as_ref())?;
        require(
            next.legacy_links.starts_with(&self.legacy_links),
            "invalid_transition",
        )?;
        for (alias, slot) in &self.retry_aliases {
            require(
                next.retry_aliases.get(alias) == Some(slot),
                "retry_conflict",
            )?;
        }
        for (slot, claim) in &self.claims {
            require(next.claims.get(slot) == Some(claim), "retry_conflict")?;
        }
        for (id, old) in &self.operations {
            let new = next.operations.get(id).ok_or("invalid_transition")?;
            require(
                old.plan == new.plan
                    && old.t0 == new.t0
                    && new.attempts.len() >= old.attempts.len()
                    && (!old.cancel_requested || new.cancel_requested),
                "invalid_transition",
            )?;
            if old.terminal() {
                require(old == new, "invalid_transition")?;
            }
            if old.prestart.is_some() {
                require(new.prestart.is_some(), "invalid_transition")?;
            }
            for (a, b) in old.attempts.iter().zip(&new.attempts) {
                require(
                    a.permit == b.permit
                        && (a.consumption.is_none() || a.consumption == b.consumption),
                    "invalid_transition",
                )?;
                if let Some(r) = &a.receipt {
                    let next = b.receipt.as_ref().ok_or("invalid_transition")?;
                    d::receipt_successor(r, next)?;
                }
                if a.settlement
                    .as_ref()
                    .is_some_and(|s| s.value()["terminal"] == true)
                {
                    require(a == b, "invalid_transition")?;
                }
                require(
                    b.recoveries.starts_with(&a.recoveries),
                    "invalid_transition",
                )?;
            }
        }
        crate::output_collection::successor(self,next)?;
        next.validate()
    }
    /// Cross-record invariants for a complete logical state image.
    pub fn validate(&self) -> Result<()> {
        crate::output_collection::validate_state(self)?;
        let mut diagnostic_bytes=0usize;
        for (id,diagnostic) in &self.diagnostics {
            crate::execution_diagnostic::check(diagnostic)?;
            diagnostic_bytes=diagnostic_bytes.checked_add(crate::execution_diagnostic::entry_bytes(id,diagnostic)?)
                .ok_or("bounds_exceeded")?;
            let owner=&diagnostic["owner"];
            let broker=self.broker.value();
            require(owner["operation_id"]==*id && owner["broker_ref"]==broker["ref"]
                && owner["broker_generation"]==broker["generation"]
                && owner["store_uuid"]==broker["store_uuid"]
                && owner["store_generation"]==broker["store_generation"], "retention_binding")?;
        }
        require(self.diagnostics.len()<=crate::execution_diagnostic::MAX_RESULTS
            && diagnostic_bytes<=crate::execution_diagnostic::MAX_BYTES,"retention_budget")?;
        crate::host_admin::validate_links(&self.legacy_links)?;
        if let Some(p) = &self.native_policy {
            crate::host_admin::validate(p, self.broker.value())?;
        }
        require(
            self.native_policy.is_some()
                || (self.legacy_links.is_empty() && self.retry_aliases.is_empty()),
            "quarantined",
        )?;
        for (alias, slot) in &self.retry_aliases {
            require(
                self.claims.contains_key(slot) && alias.len() == 64,
                "retry_unverifiable",
            )?;
        }
        if self.native_policy.is_some() {
            for (slot, claim) in &self.claims {
                for alias in climax_contracts::migration::reservation_slots(
                    &claim.value()["retry"],
                    &self.legacy_links,
                )? {
                    require(
                        self.retry_aliases.get(&alias) == Some(slot),
                        "retry_unverifiable",
                    )?;
                }
            }
        }
        if let Some(policy) = &self.policy_selection {
            validate_policy_selection(policy)?;
        }
        for (slot, c) in &self.claims {
            let c = c.value();
            require(
                *slot == d::retry_slot(&c["retry"])? && c["slot_digest"] == *slot,
                "binding_mismatch",
            )?;
            if c["kind"] == "local_owner" {
                let o = self.operation(&c["owner"])?;
                require(
                    o.t0.value()["retry_slot"] == *slot
                        && c["request_fingerprint"] == o.plan.value()["request_fingerprint"],
                    "binding_mismatch",
                )?;
            } else {
                require(
                    c["owner"]["store_uuid"] != self.broker.value()["store_uuid"],
                    "foreign_owner",
                )?;
            }
        }
        let mut locks = BTreeSet::new();
        let mut nonces = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for op in self.operations.values() {
            if op.plan().value()["schema"] == "climax.plan/2" {
                let evidence = op.plan().online_evidence().ok_or("quarantined")?;
                require(
                    op.t0.value()["authority_evidence_digest"]
                        == climax_contracts::native::digest_v2(
                            "authority-evidence",
                            evidence.value(),
                        )?
                        && op.t0.value()["lease_derivation_digest"] == serde_json::to_value(op.plan().lease_derivation()?.map(|d|climax_contracts::native::digest_v2("lease-derivation",d.value())).transpose()?).map_err(|_|"schema_invalid")?,
                    "binding_mismatch",
                )?;
            }
            d::bind_t0(op.t0.value(), op.plan.value())?;
            let slot = d::retry_slot(&op.plan.value()["retry"])?;
            let c = self.claims.get(&slot).ok_or("quarantined")?.value();
            require(
                c["kind"] == "local_owner" && c["owner"] == op.plan.value()["owner"],
                "foreign_owner",
            )?;
            require(
                op.prestart.is_none() || op.attempts.is_empty(),
                "invalid_transition",
            )?;
            if op.holds_locks() {
                for lock in d::arr(&op.t0.value()["locks"]) {
                    require(locks.insert(d::text(&lock["resource"])), "unready")?;
                }
            }
            for a in &op.attempts {
                d::bind_permit(op.t0.value(), a.permit.value(), op.plan.value())?;
                require(
                    nonces.insert(d::text(&a.permit.value()["nonce"]))
                        && ids.insert(d::text(&a.permit.value()["attempt_id"])),
                    "invalid_transition",
                )?;
                if let Some(c) = &a.consumption {
                    d::bind_consumption(a.permit.value(), c.value())?;
                }
                if let Some(s) = &a.settlement {
                    d::settle_decision(
                        op.t0.value(),
                        Some(a.permit.value()),
                        a.consumption.as_ref().map(Record::value),
                        a.receipt.as_ref().map(Record::value),
                        s.value(),
                        op.plan.value(),
                        None,
                    )?;
                }
            }
        }
        require(
            nonces
                .into_iter()
                .map(str::to_owned)
                .collect::<BTreeSet<_>>()
                == self.nonces
                && ids.into_iter().map(str::to_owned).collect::<BTreeSet<_>>() == self.attempt_ids,
            "invalid_transition",
        )?;
        Ok(())
    }
}
/// One serialized transaction, including current policy/readiness/evidence checks.
/// A rejected change or stale expected revision leaves the domain image unchanged.
/// Durable stores must make success crash durable before exposing a permit.
/// Production's Durable wrapper also publishes the protected floor before return.
/// Uncertain commit/publication poisons the writer; an error is not proof that no
/// durable change occurred.
/// Retain the host authority serialization/fencing boundary through closure/commit.
/// Missing/ambiguous restore history must quarantine, never reconstruct vacancy.
pub trait DomainStore {
    /// Current native admission namespace for authenticated inventory.
    fn execution_generation(&mut self) -> Result<Option<&str>> { Ok(None) }
    fn require_unspent_request(&self, _retry: &Value, _raw: &[u8]) -> Result<()> { Ok(()) }


    /// Reclaim only unused physical slack after original native completion proof.
    fn retire_completion(&mut self,_owner:&Value)->Result<()> {Ok(())}
    /// Atomically retain the current signed renewal under this original writer.
    /// This bounded read-model slot grants nothing on reopen and never replaces
    /// policy/operation history or advances its security floor.
    fn retain_offline_lease(&mut self, _revision:u64, _lease:&climax_contracts::native::Record) -> Result<()> {
        Err("unsupported_offline_store")
    }
    fn snapshot(&self) -> Result<DomainState>;
    /// Validate the callback and successor even when unchanged. An exact
    /// no-change result retains the revision and consumes no durable commit.
    fn transaction<T>(
        &mut self,
        expected_revision: u64,
        change: impl FnOnce(&mut DomainState) -> Result<T>,
    ) -> Result<T>;
}
#[derive(Clone, Debug)]
pub struct MemoryStore {
    state: DomainState,
    fail_next_commit: bool,
}
impl MemoryStore {
    /// Disposable validation image of the actual locked owner. This never emits
    /// an acknowledgement or substitutes for a durable selection transaction.
    pub(crate) fn preview(state: DomainState) -> Result<Self> {
        state.validate()?;
        Ok(Self { state, fail_next_commit: false })
    }
    /// Synthetic initial fence facts only. This is NOT a live import or completeness
    /// proof. No method later clears/replaces an installed claim or enables a fence.
    pub fn new(broker: Record, foreign_claims: Vec<Record>, fence_complete: bool) -> Result<Self> {
        require(broker.definition() == "component", "schema_invalid")?;
        let mut claims = BTreeMap::new();
        for c in foreign_claims {
            require(
                c.definition() == "retry-claim" && c.value()["kind"] == "foreign_tombstone",
                "foreign_owner",
            )?;
            let v = c.value();
            require(
                !v["source"].is_null()
                    && v["source"]["store_uuid"] == v["owner"]["store_uuid"]
                    && v["source"]["store_generation"] == v["owner"]["store_generation"],
                "binding_mismatch",
            )?;
            let slot = d::retry_slot(&v["retry"])?;
            require(claims.insert(slot, c).is_none(), "retry_conflict")?;
        }
        let state = DomainState {
            revision: 0,
            sequence: 0,
            broker,
            fence_complete,
            policy_selection: None,
            native_policy: None,
            legacy_links: vec![],
            retry_aliases: BTreeMap::new(),
            claims,
            operations: BTreeMap::new(),
            nonces: BTreeSet::new(),
            attempt_ids: BTreeSet::new(),
            output_collections: BTreeMap::new(),
            diagnostics: BTreeMap::new(),
        };
        state.validate()?;
        Ok(Self {
            state,
            fail_next_commit: false,
        })
    }
    pub fn fail_next_commit(&mut self) {
        self.fail_next_commit = true;
    }
}
impl DomainStore for MemoryStore {
    fn retain_offline_lease(&mut self, revision:u64, _lease:&climax_contracts::native::Record) -> Result<()> {
        require(self.state.revision==revision,"invalid_transition")?;
        if self.fail_next_commit {self.fail_next_commit=false;return Err("quarantined");}
        Ok(()) // synthetic store has no recovery/audit persistence
    }
    fn snapshot(&self) -> Result<DomainState> {
        Ok(self.state.clone())
    }
    fn transaction<T>(
        &mut self,
        expected_revision: u64,
        change: impl FnOnce(&mut DomainState) -> Result<T>,
    ) -> Result<T> {
        require(
            self.state.revision == expected_revision,
            "invalid_transition",
        )?;
        let mut next = self.state.clone();
        let result = change(&mut next)?;
        self.state.validate_successor(&next)?;
        if next == self.state { return Ok(result); }
        if self.fail_next_commit {
            self.fail_next_commit = false;
            return Err("quarantined");
        }
        next.revision = next.revision.checked_add(1).ok_or("bounds_exceeded")?;
        validate(&json!(next.sequence), "uint")?;
        self.state = next;
        Ok(result)
    }
}

#[cfg(test)]
mod safe_update_tests {
    use super::*;
    #[test]
    fn safe_update_requires_terminal_proven_settlement_even_without_a_process() {
        let corpus: Value = serde_json::from_str(include_str!("../../../tests/conformance/climax/v1/corpus.json")).unwrap();
        let f = &corpus["fixtures"];
        let mut attempt = Attempt { permit: Record::from_value(f["t1"].clone(), "t1").unwrap(),
            consumption: None, receipt: None, settlement: None, recoveries: vec![] };
        assert!(!attempt.update_quiescent());
        attempt.consumption = Some(Record::from_value(f["consumption"].clone(), "consumption").unwrap());
        attempt.receipt = Some(Record::from_value(f["receipt"].clone(), "receipt").unwrap());
        assert!(!attempt.update_quiescent(), "physical receipt is not broker settlement");
        attempt.settlement = Some(Record::from_value(f["t2"].clone(), "t2").unwrap());
        assert!(attempt.update_quiescent());
        for (field,value) in [("cleanup", "unknown"), ("residue", "present"), ("residue", "unknown"), ("residue", "transferred")] {
            let mut settlement = f["t2"].clone();
            settlement["facts"][field] = json!(value);
            attempt.settlement = Some(Record::from_value(settlement, "t2").unwrap());
            assert!(!attempt.update_quiescent(), "{field}={value}");
        }
        let mut settlement = f["t2"].clone(); settlement["terminal"] = json!(false);
        attempt.settlement = Some(Record::from_value(settlement, "t2").unwrap());
        assert!(!attempt.update_quiescent());
    }
}
