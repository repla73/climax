//! Serialized broker lifecycle. All outputs are in-memory domain records only.
use crate::{
    decisions::{self as d, require},
    plan::{self, CheckStage, Control, HostAuthority, RecoveryProof, ResolvedPlan},
    store::{Attempt, DomainStore, Operation},
};
use climax_contracts::{
    Result,
    canonical::{canonical, hex, parse},
    schema::{Record, validate},
    wire::digest,
};
use serde_json::{Value, json};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admission {
    Reserved {
        owner: Value,
        plan_digest: String,
    },
    Existing {
        claim: Record,
        disposition: &'static str,
    },
}
/// Only a successful broker issuance constructs this token. It models authenticated
/// delivery to a fake endpoint; it is neither a signature nor a real start handle.
#[derive(Clone, Debug)]
pub struct IssuedPermit {
    pub(crate) record: Record,
    pub(crate) plan: ResolvedPlan,
    pub(crate) t0: Record,
}
impl IssuedPermit {
    pub fn record(&self) -> &Record {
        &self.record
    }
}
pub struct Broker<S: DomainStore> {
    store: S,
    pub(crate) offline_runtime: crate::offline::Runtime,
    /// Process-local negative replay floor only; no positive resolution cache.
    pub(crate) continuity_floor: u64,
}
impl<S: DomainStore> Broker<S> {
    pub fn new(store: S) -> Self {
        Self { store, offline_runtime: Default::default(), continuity_floor: 0 }
    }
    pub fn store(&self) -> &S {
        &self.store
    }
    /// Read-only observation in the existing native fixture build. No setter,
    /// proof injection or production acceptance path is exposed.
    #[cfg(any(test, feature = "test-observation"))]
    pub fn observed_continuity_floor(&self) -> u64 { self.continuity_floor }
    pub(crate) fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }
    pub fn into_store(self) -> S {
        self.store
    }
    pub fn admit(
        &mut self,
        revision: u64,
        retry: &Record,
        original: &[u8],
        host: &impl HostAuthority,
    ) -> Result<Admission> {
        require(retry.definition() == "retry_identity", "schema_invalid")?;
        host.authenticate_retry(retry, original)?;
        let slot = d::retry_slot(retry.value())?;
        self.store.transaction(revision, |state| {
            require(state.fence_complete, "quarantined")?;
            if let Some(existing) =
                crate::online::historical_lookup(state, retry.value(), original)?
            {
                return Ok(existing);
            }
            // Lookup deliberately precedes target request/plan/schema/identity resolution.
            if let Some(claim) = state.claims.get(&slot) {
                require(
                    retry.value()["request_contract"] == claim.value()["retry"]["request_contract"],
                    "retry_conflict",
                )?;
                let legacy = claim.value()["comparison"] == "legacy_digest";
                let fingerprint = if legacy {
                    require(host.compare_legacy(claim, original)?, "retry_conflict")?;
                    claim.value()["request_fingerprint"].clone()
                } else {
                    require(
                        claim.value()["comparison"] != "unverifiable",
                        "retry_unverifiable",
                    )?;
                    json!(digest(
                        "request",
                        &parse(original).map_err(|_| "retry_unverifiable")?
                    )?)
                };
                let disposition = d::retry_decision(
                    retry.value(),
                    &fingerprint,
                    Some(claim.value()),
                    true,
                    d::text(&state.broker.value()["store_uuid"]),
                    legacy,
                )?;
                return Ok(Admission::Existing {
                    claim: claim.clone(),
                    disposition,
                });
            }
            let request = Record::decode(original, "public-request", false)?;
            require(
                request.value()["retry"] == *retry.value(),
                "binding_mismatch",
            )?;
            let resolution = host.resolve(&request)?;
            let plan = ResolvedPlan::resolve(request, &resolution)?;
            require(
                plan.value()["components"]["broker"] == *state.broker.value(),
                "stale_identity",
            )?;
            plan::verify(&plan, &resolution.locks, host, CheckStage::Admission)?;
            let owner = plan.value()["owner"].clone();
            let id = d::text(&owner["operation_id"]).to_owned();
            require(!state.operations.contains_key(&id), "retry_conflict")?;
            state.require_physical_slot(&plan, None)?;
            let t0 = climax_contracts::wire::record(
                json!({
"schema":"climax.t0/1",
"owner":owner,
"retry_slot":slot,
"request_fingerprint":plan.value()["request_fingerprint"],
"plan_digest":plan.digest(),
"invocation_digest":plan.value()["invocation_digest"],
"identity":plan.value()["identity"],
"sequence":state.sequence()?,
"status":"reserved",
"locks":resolution.locks}),
                "t0",
            )?;
            let claim = climax_contracts::wire::record(
                json!({
"schema":"climax.retry-claim/1",
"kind":"local_owner",
"retry":retry.value(),
"slot_digest":slot,
"request_fingerprint":plan.value()["request_fingerprint"],
"original_request_hex":hex(plan.request().original_bytes()),
"comparison":"exact_bytes",
"legacy_digest_domain":null,
"owner":owner,
"source_route_generation":plan.value()["identity"]["broker"]["generation"],
"source":null,
"terminal_projection":null,
"runnable":false}),
                "retry-claim",
            )?;
            let plan_digest = plan.digest();
            state.claims.insert(slot, claim);
            state.operations.insert(
                id,
                Operation {
                    plan,
                    t0,
                    attempts: vec![],
                    prestart: None,
                    settlement: None,
                    cancel_requested: false,
                    retry_actor: None,
                },
            );
            // Store validation checks locks and owner/claim bijection before either row commits.
            Ok(Admission::Reserved { owner, plan_digest })
        })
    }
    pub fn status(&self, owner: &Value, host: &impl HostAuthority) -> Result<Operation> {
        let state = self.store.snapshot()?;
        let op = state.operation(owner)?;
        host.authorize_control(&op.plan, Control::Status)?;
        Ok(op.clone())
    }
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        &mut self,
        revision: u64,
        owner: &Value,
        attempt_id: &str,
        nonce: &str,
        expires_ms: i64,
        actor: Option<&str>,
        host: &impl HostAuthority,
    ) -> Result<IssuedPermit> {
        if self.store.snapshot()?.operation(owner)?.plan().value()["schema"] == "climax.plan/2" {
            return self.issue_online_as(
                revision,
                owner,
                attempt_id,
                nonce,
                u64::try_from(expires_ms).map_err(|_| "expired")?,
                actor,
                &crate::online::HostResources(host),
                host.online_clock()?,
            );
        }
        validate(&json!(attempt_id), "id")?;
        validate(&json!(nonce), "id")?;
        validate(&json!(expires_ms), "positive")?;
        self.store.transaction(revision, |state| {
            let op = state.operation(owner)?;
            require(
                !op.terminal() && op.prestart.is_none() && !op.cancel_requested,
                "invalid_transition",
            )?;
            if op.attempts.is_empty() {
                require(actor.is_none(), "authority_denied")?;
            } else {
                require(
                    op.retry_actor.as_deref().is_some() && op.retry_actor.as_deref() == actor,
                    "authority_denied",
                )?;
                host.authorize_retry_actor(&op.plan, actor.ok_or("authority_denied")?)?;
            }
            require(
                !state.nonces.contains(nonce) && !state.attempt_ids.contains(attempt_id),
                "invalid_transition",
            )?;
            let f = plan::verify(&op.plan, &op.t0.value()["locks"], host, CheckStage::Start)?;
            state.require_physical_slot(&op.plan, Some(owner))?;
            require(
                expires_ms > f.now_ms && expires_ms - f.now_ms <= f.max_permit_lifetime_ms,
                "authority_denied",
            )?;
            let skew = d::num(&f.authority["max_clock_skew_ms"]);
            let grant_expiry = d::num(&f.authority["grant"]["expires_ms"]);
            require(expires_ms <= grant_expiry, "authority_denied")?;
            let mut effective_expiry = expires_ms.min(grant_expiry);
            if op.plan.value()["bounds"]["lifetime"]["kind"] == "bounded" {
                let deadline = d::num(&op.plan.value()["bounds"]["lifetime"]["deadline_ms"]);
                require(expires_ms <= deadline, "authority_denied")?;
                effective_expiry = effective_expiry.min(deadline);
            }
            if let Some(delegation) = &f.delegation {
                effective_expiry = effective_expiry.min(d::num(&delegation.value()["expires_ms"]));
            }
            // The new permit starts at now. Full uncertainty containment makes
            // now + skew the earliest consumer clock reading; its upper edge
            // must still precede every expiry. Current freshness alone cannot
            // establish a nonempty consumption window. Check before recording T1.
            require(f.now_ms + 2 * skew < effective_expiry, "authority_denied")?;
            let plan = op.plan.clone();
            let t0 = op.t0.clone();
            let p = climax_contracts::wire::record(
                json!({
"schema":"climax.t1/1",
"owner":owner,
"t0_sequence":t0.value()["sequence"],
"sequence":state.sequence()?,
"plan_digest":plan.digest(),
"invocation_digest":plan.value()["invocation_digest"],
"identity":plan.value()["identity"],
"attempt_id":attempt_id,
"nonce":nonce,
"endpoint":d::endpoint(plan.value()),
"not_before_ms":f.now_ms,
"expires_ms":expires_ms}),
                "t1",
            )?;
            d::start_decision(
                t0.value(),
                p.value(),
                plan.value(),
                None,
                f.now_ms,
                true,
                &f.identity,
                true,
                true,
                false,
                false,
            )?;
            state.nonces.insert(nonce.into());
            state.attempt_ids.insert(attempt_id.into());
            let op = state.operation_mut(owner)?;
            op.attempts.push(Attempt {
                permit: p.clone(),
                consumption: None,
                receipt: None,
                settlement: None,
                recoveries: vec![],
            });
            op.retry_actor = None;
            op.settlement = None;
            Ok(IssuedPermit {
                record: p,
                plan,
                t0,
            })
        })
    }
    /// Imports authenticated endpoint-owned observation; the broker never creates it.
    pub fn observe_consumption(
        &mut self,
        revision: u64,
        owner: &Value,
        consumption: Record,
        host: &impl HostAuthority,
    ) -> Result<()> {
        require(consumption.definition() == "consumption", "schema_invalid")?;
        self.store.transaction(revision, |state| {
            let op = state.operation_mut(owner)?;
            host.authorize_control(&op.plan, Control::Reconcile)?;
            host.verify_evidence(&op.plan, &consumption)?;
            let a = op.attempts.last_mut().ok_or("invalid_transition")?;
            d::bind_consumption(a.permit.value(), consumption.value())?;
            if let Some(old) = &a.consumption {
                return require(*old == consumption, "binding_mismatch");
            }
            require(
                !op.settlement
                    .as_ref()
                    .is_some_and(|s| s.value()["terminal"] == true),
                "invalid_transition",
            )?;
            a.consumption = Some(consumption);
            op.retry_actor = None; // New possible-start evidence invalidates a pending retry.
            Ok(())
        })
    }
    pub fn cancel(
        &mut self,
        revision: u64,
        owner: &Value,
        host: &impl HostAuthority,
    ) -> Result<()> {
        self.store.transaction(revision, |state| {
            let op = state.operation_mut(owner)?;
            host.authorize_control(&op.plan, Control::Cancel)?;
            if !op.terminal() {
                op.cancel_requested = true;
                op.retry_actor = None;
            }
            // A request is not a no-start proof and creates neither receipt nor T2.
            Ok(())
        })
    }
    /// The broker constructs its own pre-T1 record from positively verified local
    /// preparation/cleanup facts. A Prepare correlation ID never becomes an attempt.
    pub fn prestart(
        &mut self,
        revision: u64,
        owner: &Value,
        disposition: &str,
        reason_digest: &str,
        facts: Value,
        host: &impl HostAuthority,
    ) -> Result<Record> {
        self.prestart_with_original_fence(revision, owner, disposition, reason_digest, facts, host, None)
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prestart_with_original_fence(&mut self, revision: u64, owner: &Value, disposition: &str,
        reason_digest: &str, facts: Value, host: &impl HostAuthority, observed: Option<&Value>) -> Result<Record> {
        validate(&facts, "facts")?;
        validate(&json!(reason_digest), "digest")?;
        require(
            ["preparation_failed", "cancelled_before_start"].contains(&disposition),
            "schema_invalid",
        )?;
        self.store.transaction(revision, |state| {
            let op = state.operation(owner)?;
            host.authorize_control(&op.plan, Control::Reconcile)?;
            require(
                !op.terminal() && op.attempts.is_empty(),
                "invalid_transition",
            )?;
            if op.cancel_requested && disposition == "preparation_failed" {
                let fence = observed.ok_or("invalid_transition")?;
                require(fence["owner"] == *owner && fence["writer"] == op.plan.value()["components"]["supervisor"]
                    && fence["plan_digest"] == op.plan.digest() && fence["t0_sequence"] == op.t0.value()["sequence"]
                    && fence["request"]["kind"] == "prestart" && fence["request"].get("permit_hex") == Some(&Value::Null)
                    && fence["request"]["disposition"] == disposition && fence["request"]["reason_digest"] == reason_digest
                    && fence["no_consumption"] == true && fence["dispatch_fenced"] == true
                    && fence["cleanup"] == "proven" && fence["residue"] == "none"
                    && facts["absence_proof"] == climax_contracts::canonical::raw_digest(&canonical(fence)?),
                    "invalid_transition")?;
            } else {
                require((disposition == "cancelled_before_start") == op.cancel_requested, "invalid_transition")?;
            }
            let op = op.clone();
            let evidence = climax_contracts::wire::record(
                json!({
"schema":if op.plan.value()["schema"]=="climax.plan/2"{"climax.prestart-evidence/2"}else{"climax.prestart-evidence/1"},
"writer":op.plan.value()["components"]["broker"],
"owner":owner,
"t0_sequence":op.t0.value()["sequence"],
"sequence":state.sequence()?,
"plan_digest":op.plan.digest(),
"invocation_digest":op.plan.value()["invocation_digest"],
"disposition":disposition,
"reason_digest":reason_digest,
"no_t1_issued":true,
"dispatch_absent":true,
"facts":facts}),
                "prestart-evidence",
            )?;
            host.verify_evidence(&op.plan, &evidence)?;
            let outcome = d::settlement(
                &facts,
                &op.plan.value()["bounds"]["required_evidence"],
                Some(disposition),
            )?;
            let t2 = settlement_record(
                &op,
                state.sequence()?,
                &facts,
                outcome,
                None,
                Some(&evidence),
            )?;
            d::settle_decision(
                op.t0.value(),
                None,
                None,
                None,
                t2.value(),
                op.plan.value(),
                Some(evidence.value()),
            )?;
            let op = state.operation_mut(owner)?;
            op.prestart = Some(evidence);
            op.settlement = Some(t2.clone());
            Ok(t2)
        })
    }
    pub fn settle(
        &mut self,
        revision: u64,
        owner: &Value,
        receipt: Record,
        host: &impl HostAuthority,
    ) -> Result<Record> {
        require(receipt.definition() == "receipt", "schema_invalid")?;
        self.store.transaction(revision, |state| {
            let op = state.operation(owner)?;
            host.authorize_control(&op.plan, Control::Reconcile)?;
            host.verify_evidence(&op.plan, &receipt)?;
            let a = op.attempts.last().ok_or("invalid_transition")?;
            if a.receipt.as_ref() == Some(&receipt) {
                return a.settlement.clone().ok_or("invalid_transition");
            }
            require(!op.terminal(), "invalid_transition")?;
            if let Some(old) = &a.receipt {
                d::receipt_successor(old, &receipt)?;
            }
            let facts = &receipt.value()["facts"];
            // Cancellation intent may race with an already completed physical
            // operation. It cannot require the original writer to rewrite facts.
            // Evidence authentication, receipt succession and settlement rules
            // still determine the outcome; the durable intent remains recorded.
            let outcome =
                d::settlement(facts, &op.plan.value()["bounds"]["required_evidence"], None)?;
            let op = op.clone();
            let t2 =
                settlement_record(&op, state.sequence()?, facts, outcome, Some(&receipt), None)?;
            let a = op.attempts.last().ok_or("invalid_transition")?;
            d::settle_decision(
                op.t0.value(),
                Some(a.permit.value()),
                a.consumption.as_ref().map(Record::value),
                Some(receipt.value()),
                t2.value(),
                op.plan.value(),
                None,
            )?;
            let op = state.operation_mut(owner)?;
            let a = op.attempts.last_mut().ok_or("invalid_transition")?;
            a.receipt = Some(receipt);
            a.settlement = Some(t2.clone());
            op.settlement = Some(t2.clone());
            op.retry_actor = None;
            Ok(t2)
        })
    }
    pub fn authorize_retry(
        &mut self,
        revision: u64,
        owner: &Value,
        proof: RecoveryProof,
        host: &impl HostAuthority,
    ) -> Result<()> {
        self.authorize_retry_observed(revision,owner,proof,host,None)
    }
    pub(crate) fn authorize_retry_observed(
        &mut self,revision:u64,owner:&Value,proof:RecoveryProof,host:&impl HostAuthority,
        observation:Option<(&Value,&Value)>,
    )->Result<()> {
        validate(&proof.owner, "owner")?;
        validate(&json!(proof.plan_digest), "digest")?;
        for v in [&proof.attempt_id, &proof.actor, &proof.proof_ref] {
            validate(&json!(v), "id")?;
        }
        let runtime = self.offline_runtime.clone();
        self.store.transaction(revision, |state| {
            if state.operation(owner)?.plan().value()["schema"] == "climax.plan/2" {
                crate::online::current(
                    &crate::offline::execution_view(state.native_policy.as_ref().ok_or("not_initialized")?.clone(), &runtime, host.online_clock()?)?,
                    state.operation(owner)?,
                    &crate::online::HostResources(host),
                    host.online_clock()?,
                )?;
            }
            let op = state.operation_mut(owner)?;
            host.authorize_control(&op.plan, Control::Reconcile)?;
            require(
                !op.terminal() && !op.cancel_requested && op.retry_actor.is_none(),
                "invalid_transition",
            )?;
            require(proof.owner == *owner, "foreign_owner")?;
            let a = op.attempts.last().ok_or("invalid_transition")?;
            require(
                proof.attempt_id == a.permit.value()["attempt_id"]
                    && proof.plan_digest == op.plan.digest(),
                "binding_mismatch",
            )?;
            let recovery = &op.plan.value()["bounds"]["recovery"];
            require(recovery["classification"] != "one_shot", "outcome_unknown")?;
            require(
                proof.query_contract == recovery["query_contract"]
                    && proof.absent_predicate == recovery["absent_predicate"],
                "binding_mismatch",
            )?;
            let current = plan::verify(
                &op.plan,
                &op.t0.value()["locks"],
                host,
                CheckStage::Recovery,
            )?;
            // This model supports retry only after the old permit validity interval.
            // Expiry alone is insufficient: the verifier must also positively fence
            // any consumed/in-flight dispatch and prove the committed target absent.
            require(
                current.now_ms - d::num(&current.authority["max_clock_skew_ms"])
                    >= d::num(&a.permit.value()["expires_ms"]),
                "outcome_unknown",
            )?;
            host.verify_absence(&op.plan, &proof)?;
            host.authorize_retry_actor(&op.plan, &proof.actor)?;
            // Missing consumption/receipt never proves absence. Only this separately
            // verified original-target query can permit a fresh one-use attempt.
            op.retry_actor = Some(proof.actor.clone());
            op.attempts
                .last_mut()
                .ok_or("invalid_transition")?
                .recoveries
                .push(proof);
            if let Some((fence,floor))=observation {
                let attempt=state.operation(owner)?.attempts().last().ok_or("invalid_transition")?.permit().value()["attempt_id"].clone();
                crate::retry_collection::record(state,owner,&attempt,fence,floor)?;
            }
            Ok(())
        })
    }
}
fn settlement_record(
    op: &Operation,
    sequence: i64,
    facts: &Value,
    outcome: &str,
    receipt: Option<&Record>,
    prestart: Option<&Record>,
) -> Result<Record> {
    climax_contracts::wire::record(
        json!({
"schema":if op.plan.value()["schema"]=="climax.plan/2"{"climax.t2/2"}else{"climax.t2/1"},
"owner":op.plan.value()["owner"],
"t0_sequence":op.t0.value()["sequence"],
"sequence":sequence,
"plan_digest":op.plan.digest(),
"invocation_digest":op.plan.value()["invocation_digest"],
"attempt_id":receipt.map(|r| r.value()["attempt_id"].clone()),
"receipt_digest":receipt.map(|r| digest("receipt",
r.value())).transpose()?,
"prestart_evidence_digest":prestart.map(|r| digest("prestart",
r.value())).transpose()?,
"facts":facts,
"outcome":outcome,
"terminal":outcome != "outcome_unknown"}),
        "t2",
    )
}
/// Helper for trusted test/adapters to preserve canonical original request bytes.
pub fn request_bytes(value: &Value) -> Result<Vec<u8>> {
    validate(value, "public-request")?;
    canonical(value)
}
