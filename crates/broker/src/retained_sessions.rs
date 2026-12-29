//! Only the existing nonterminal-operation policy loop consumes these proofs.
use super::*;
use climax_host_channel::continuity::{Answer, Outcome, Query, DOMAIN, LEGACY_DOMAIN, INDEXED_DOMAIN, MAX_REFERENCES};
use climax_host_channel::idle::{PolicyHead, Probe};
use std::{collections::BTreeMap, time::{Duration, Instant}};

struct VerifiedExistingOperation<'a> { operation: &'a Operation }
impl<'a> VerifiedExistingOperation<'a> {
    fn verify(operation: &'a Operation, native_policy: &Value) -> Result<Self> {
        let plan = operation.plan();
        let value = plan.value();
        require(!operation.terminal() && value["schema"] == "climax.plan/2"
            && value["authority"]["evidence_kind"] != "bounded_offline", "authentication")?;
        let envelope = plan.online_evidence().ok_or("authentication")?;
        let evidence = climax_host_channel::verify_native(envelope, "online-authorization",
            d::text(&native_policy["trust"]["key_ref"]), &trust_key(native_policy)?)?;
        n::bind_online(&evidence,
            &n::Record::decode(plan.request().original_bytes(), "public-request", true)?,
            &n::Record::decode(plan.record().original_bytes(), "plan", true)?)?;
        let original = az::Time { now_ms: uint(&value["created_ms"])?, skew_ms: 0 };
        original.contains(uint(&evidence.value()["validity"]["not_before_ms"])?,
            uint(&evidence.value()["validity"]["expires_ms"])?)?;
        require(evidence.value()["policy"]["authority_id"] == native_policy["trust"]["authority_id"]
            && evidence.value()["policy"]["authority_generation"] == native_policy["trust"]["authority_generation"]
            && evidence.value()["target"] == native_policy["trust"]["target"]
            && operation.t0().value()["owner"] == value["owner"]
            && operation.t0().value()["plan_digest"] == plan.digest()
            && operation.t0().value()["request_fingerprint"] == value["request_fingerprint"]
            && operation.t0().value()["authority_evidence_digest"] == n::digest_v2("authority-evidence", envelope.value())?,
            "binding_mismatch")?;
        Ok(Self { operation })
    }
}

/// Never serialized, stored, cached or supplied by the ingress caller.
pub(super) struct VerifiedRenewalResolution {
    query: Query,
    answer: Answer,
    version: u8,
}
impl VerifiedRenewalResolution {
    pub(super) fn fence_revision(&self) -> Option<u64> { self.answer.fence_revision }
    pub(super) fn version(&self) -> u8 { self.version }
    pub(super) fn floor_sequence(&self) -> u64 { self.answer.floor_sequence }
    pub(super) fn verify<S: DomainStore>(broker: &mut Broker<S>, publication: &Publication,
        peer: &AuthenticatedPeer, query: &Query, signed: &Signed, time: az::Time) -> Result<Self> {
        let state = broker.store().snapshot()?;
        let current = state.native_policy().ok_or("not_initialized")?;
        require(query.broker_revision == state.revision()
            && query.head == PolicyHead::from_publication(publication)?
            && peer.fingerprint() == current["trust"]["channel_fingerprint"], "stale_policy")?;
        let key = trust_key(current)?;
        let (answer, version) = if let Ok(answer) = signed.verify::<Answer>(INDEXED_DOMAIN, &key) {
            (answer, 3)
        } else if let Ok(answer) = signed.verify::<Answer>(DOMAIN, &key) {
            (answer, 2)
        } else { (signed.verify::<Answer>(LEGACY_DOMAIN, &key)?, 1) };
        let minimum = current.get("session_continuity_version").and_then(Value::as_u64).unwrap_or(1);
        require(u64::from(version) >= minimum, "unsupported_downgrade")?;
        match version {
            3 => answer.verify_indexed(query, peer.binding(), broker.continuity_floor, time)?,
            2 => answer.verify(query, peer.binding(), broker.continuity_floor, time)?,
            _ => answer.verify_legacy(query, peer.binding(), broker.continuity_floor, time)?,
        }
        if let Some(fence) = current.get("session_continuity_revision") {
            require(answer.fence_revision == Some(fence.as_u64().ok_or("schema_invalid")?), "session_continuity_required")?;
        }
        // Retain the historical negative-floor semantics for /1 and /2.
        // Indexed /3 publishes its floor only with a successful application.
        if version < 3 { broker.continuity_floor = broker.continuity_floor.max(answer.floor_sequence); }
        Ok(Self { query: query.clone(), answer, version })
    }
    fn permits(&self, operation: &VerifiedExistingOperation<'_>, time: az::Time) -> Result<bool> {
        let actor = &operation.operation.plan().value()["authority"]["actor"];
        match self.version {
            3 => self.answer.verify_indexed(&self.query, &self.answer.channel_binding, self.answer.floor_sequence, time)?,
            2 => self.answer.verify(&self.query, &self.answer.channel_binding, self.answer.floor_sequence, time)?,
            _ => self.answer.verify_legacy(&self.query, &self.answer.channel_binding, self.answer.floor_sequence, time)?,
        }
        Ok(self.query.actors.iter().any(|candidate| candidate == actor)
            && actor["application"]["session_ref"].as_str().is_some_and(|reference|
                match self.answer.outcomes.get(reference) {
                    Some(Outcome::Renewed { issued_ms, expires_ms }) => {
                        let created = operation.operation.plan().value()["created_ms"].as_u64();
                        created.is_some_and(|now_ms| az::Time { now_ms, skew_ms: 0 }.contains(*issued_ms,*expires_ms).is_ok())
                            && actor["credential_expires_ms"].as_u64().is_some_and(|expiry| expiry <= *expires_ms)
                    },
                    _ => false,
                }))
    }
}

pub(super) fn retained_authorized(policy: &az::Policy, operation: &Operation,
    native_policy: &Value, resolution: Option<&VerifiedRenewalResolution>, current_time: az::Time) -> Result<bool> {
    let value = operation.plan().value();
    let authority = &value["authority"];
    let Ok(created) = uint(&value["created_ms"]) else { return Ok(false); };
    let original = az::Time { now_ms: created, skew_ms: 0 };
    let input = || az::Input { actor: &authority["actor"], action: "execution.submit",
        resource: &authority["entitlement"]["resource"], history: None,
        execution: Some(az::Execution { target: &authority["entitlement"]["target"], bounds: &value["bounds"] }), time: original };
    if let Ok(decision) = policy.authorize(input()) {
        return Ok(decision.entitlement.as_ref() == Some(&authority["entitlement"]));
    }
    // A coarse authentication error never enters the exception.
    let Ok(missing) = policy.missing_published_credential(&authority["actor"], original) else { return Ok(false); };
    let Ok(existing) = VerifiedExistingOperation::verify(operation, native_policy) else { return Ok(false); };
    let Some(proof) = resolution else { return Ok(false); };
    if !proof.permits(&existing, current_time)? { return Ok(false); }
    Ok(missing.authorize_retained_execution(input()).is_ok_and(|decision|
        decision.entitlement.as_ref() == Some(&authority["entitlement"])))
}

impl<S: DomainStore> Broker<S> {
    /// Bounded protected-state selection. The caller sends this only over the
    /// explicitly negotiated enrolled v3 host channel, never via public ingress.
    pub fn retained_session_query(&self, publication: &Publication, peer: &AuthenticatedPeer,
        time: az::Time, deadline_ms: u64) -> Result<Option<Query>> {
        let state = self.store().snapshot()?;
        let current = state.native_policy().ok_or("not_initialized")?;
        require(publication.channel_binding == peer.binding()
            && current["trust"]["channel_fingerprint"] == peer.fingerprint(), "authentication")?;
        let update: Value = publication.update.verify(UPDATE, &trust_key(current)?)?;
        let selected = json!({"trust":current["trust"],"selected":{"update":update,"signed":publication.update,"policy":publication.policy}});
        let Some(policy) = verified_selected_policy(&selected)? else { return Ok(None); };
        if policy.value()["installation"]["mode"] != "online"
            || policy.value()["installation"]["maintenance"] == true { return Ok(None); }
        let mut actors = BTreeMap::new();
        let until = Instant::now() + Duration::from_millis(100.min(deadline_ms.saturating_sub(time.now_ms)));
        for (index, operation) in state.operations().values().enumerate() {
            require(index < 65_536 && (index % 64 != 0 || Instant::now() < until), "backpressure")?;
            let value = operation.plan().value();
            if operation.terminal() || value["schema"] != "climax.plan/2"
                || value["bounds"]["interruption"] != "cancel_on_revoke" { continue; }
            let actor = &value["authority"]["actor"];
            let original = az::Time { now_ms: uint(&value["created_ms"])?, skew_ms: 0 };
            if policy.missing_published_credential(actor, original).is_err()
                || VerifiedExistingOperation::verify(operation, current).is_err() { continue; }
            let reference = actor["application"]["session_ref"].as_str().ok_or("authentication")?;
            if let Some(previous) = actors.insert(reference.to_owned(), actor.clone()) {
                require(previous == *actor, "binding_mismatch")?;
            }
            require(actors.len() <= MAX_REFERENCES, "backpressure")?;
        }
        require(Instant::now() < until, "backpressure")?;
        let head = PolicyHead::from_publication(publication)?;
        let nonce = Probe::new(head.clone())?.nonce;
        let query = Query { schema: "climax.retained-session-query/1".into(), head, nonce,
            broker_revision: state.revision(), deadline_ms, actors: actors.into_values().collect() };
        query.validate()?;
        Ok(Some(query))
    }
}

#[cfg(test)]
#[path = "retained_sessions_guard_tests.rs"]
mod private_guard_tests;
