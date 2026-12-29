//! Read-only native retry-union discovery. No new retry store or reservation.
use crate::{broker::Broker, decisions::require, store::DomainStore};
use climax_contracts::{Result, authorization as az, canonical::unhex, migration, native as n};
use climax_host_channel::{Signed, SigningKey, online::Publication, retry_owner::{self as r, Admission, Context, Query}, transport::AuthenticatedPeer};
use serde_json::{Value, json};

// Selection is deliberately independent of request contract/version. Validate
// all claimed slots and then reuse the accepted exact-byte union oracle with
// the selected claim's original bytes. A selector never proves safe vacancy.
fn original_claim(state:&crate::store::DomainState,retry:&Value)->Result<Option<Value>> {
    if !state.fence_complete { return Err("retry_unverifiable"); }
    let slots=migration::reservation_slots(retry,&state.legacy_links)?;
    let mut found=None;
    for record in state.claims.values() {
        let claim=record.value();
        match claim["schema"].as_str() {
            Some("climax.retry-claim/1")=>climax_contracts::schema::validate(claim,"retry-claim"),
            Some("climax.retry-claim/2")=>n::validate(claim,"retry-claim"),
            _=>Err("retry_unverifiable"),
        }.map_err(|_| "retry_unverifiable")?;
        let slot=migration::slot(&claim["retry"]).map_err(|_| "retry_unverifiable")?;
        require(claim["slot_digest"]==slot,"retry_unverifiable")?;
        if slots.contains(&slot) {require(found.is_none(),"retry_unverifiable")?;found=Some(claim);}
    }
    let Some(claim)=found else {return Ok(None);};
    let raw=unhex(claim["original_request_hex"].as_str().ok_or("retry_unverifiable")?).map_err(|_| "retry_unverifiable")?;
    let answer=crate::online::lookup(state,&claim["retry"],&raw)?;
    require(answer["result"]=="existing" && answer["owner"]==claim["owner"],"retry_unverifiable")?;
    Ok(Some(claim.clone()))
}

impl<S: DomainStore> Broker<S> {
    /// Reuse the existing recovery policy verifier in a disposable preview. The
    /// original store is only read: no policy selection, journal or cancel write.
    #[allow(clippy::too_many_arguments)]
    pub fn retry_owner_recovery(&self, query: &Query, admission: &Signed,
        publication: &Publication, lease: Option<&n::Record>, peer: &AuthenticatedPeer,
        key: &SigningKey, time: az::Time) -> Result<Value> {
        self.retry_owner_recovery_with_resolution(query, admission, publication, lease, peer, key, time, None)
    }

    /// A continuity-adopted owner requires the same authenticated retained-session
    /// resolution as other recovery previews; it never changes the live store.
    #[allow(clippy::too_many_arguments)]
    pub fn retry_owner_recovery_with_resolution(&self, query: &Query, admission: &Signed,
        publication: &Publication, lease: Option<&n::Record>, peer: &AuthenticatedPeer,
        key: &SigningKey, time: az::Time,
        resolution: Option<(&climax_host_channel::continuity::Query, &Signed)>) -> Result<Value> {
        let original = self.store().snapshot().map_err(|_| "retry_unverifiable")?;
        let revision = original.revision();
        let mut preview = Broker::new(crate::store::MemoryStore::preview(original)?);
        // Match other recovery previews: a copied store is not a new trust
        // epoch, so reject signed observations below the live broker's floor.
        preview.continuity_floor = self.continuity_floor;
        preview.apply_native_policy_with_resolution(revision, publication, lease, peer, key, time, resolution)?;
        preview.retry_owner_context(query, admission, key, time)
    }

    pub fn retry_owner_context(&self, query: &Query, signed: &Signed, key: &SigningKey, time: az::Time) -> Result<Value> {
        query.validate()?;
        let state = self.store().snapshot().map_err(|_| "retry_unverifiable")?;
        let p = state.native_policy().ok_or("retry_unverifiable")?;
        let policy = crate::online::policy(p)?;
        let trust = unhex(p["trust"]["public_key_hex"].as_str().ok_or("authentication")?)?;
        let admission: Admission = signed.verify(r::ADMISSION_DOMAIN, &trust)?;
        admission.validate(query)?;
        require(admission.target == p["trust"]["target"], "scope_changed")?;
        require(admission.policy == *policy.identity(), "stale_policy")?;
        require(time.now_ms >= p["last_now_ms"].as_u64().ok_or("untrusted_time")?, "untrusted_time")?;
        time.contains(admission.validity.not_before_ms, admission.validity.expires_ms)?;
        policy.actor(&admission.actor, time)?;
        let unconfirmed = || json!({"state":"unconfirmed","owner":null});
        let retry = query.retry(&admission.actor["subject"])?;
        let Some(claim) = original_claim(&state,&retry)? else { return Ok(unconfirmed()); };
        // A foreign/retired/missing owner is never remapped to this store.
        if claim["kind"] != "local_owner" { return Ok(unconfirmed()); }
        let op = match state.operation(&claim["owner"]) { Ok(op) => op, Err(_) => return Ok(unconfirmed()) };
        let plan = op.plan().value();
        require(plan["request_fingerprint"] == claim["request_fingerprint"], "retry_unverifiable")?;
        let history = self.operation_context(&claim["owner"], key, time)?;
        let context: Value = history.verify(climax_host_channel::online::HISTORY_DOMAIN, &key.public_key())?;
        require(context["target"] == query.target, "scope_changed")?;
        let workspace = &context["workspace"];
        let historical = az::History { owner: &claim["owner"], initiator: &context["initiator"], target: &query.target,
            workspace: if workspace.is_null() { None } else { Some(workspace) } };
        // Absence and current read denial are the same discovery result. This
        // grants no retry authority; authentication and binding failures remain errors.
        match policy.authorize(az::Input { actor: &admission.actor, action: "operation.read",
            resource: &json!({"kind":"operation","owner":claim["owner"]}), history: Some(&historical), execution: None, time }) {
            Ok(_) => {},
            Err("permission_denied") => return Ok(unconfirmed()),
            Err(error) => return Err(error),
        }
        let context = Context { schema: "climax.retry-owner-context/1".into(), query_digest: query.digest()?,
            subject: admission.actor["subject"].clone(), selector: query.selector.clone(),
            original_request_fingerprint: claim["request_fingerprint"].as_str().ok_or("retry_unverifiable")?.into(),
            owner: claim["owner"].clone(), history };
        context.validate(query, &admission.actor["subject"])?;
        Ok(json!({"state":"existing","context":key.sign(r::CONTEXT_DOMAIN, &context)?}))
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MemoryStore;
    use climax_contracts::{schema::Record,wire};
    fn corpus(version:&str)->Value {
        serde_json::from_str(if version=="native" {include_str!("../../../tests/conformance/climax/v2/corpus.json")}
            else {include_str!("../../../tests/conformance/climax/v1/corpus.json")}).unwrap()
    }
    fn snapshot()->crate::store::DomainState {
        let f=corpus("native");
        MemoryStore::new(Record::from_value(f["fixtures"]["plan"]["components"]["broker"].clone(),"component").unwrap(),vec![],true).unwrap().snapshot().unwrap()
    }
    #[test]
    fn selector_query_preserves_native_legacy_foreign_and_ambiguous_claims_without_writes() {
        let native=corpus("native")["fixtures"].clone();let legacy=corpus("legacy")["fixtures"].clone();
        let retry=&native["retry_identity"];
        let mut state=snapshot();
        assert_eq!(original_claim(&state,retry).unwrap(),None);
        state.fence_complete=false;
        assert_eq!(original_claim(&state,retry),Err("retry_unverifiable"));state.fence_complete=true;
        state.legacy_links.push(native["legacy-principal-link"].clone());
        // Fixture legacy claims retain their foreign source owner. Nothing is
        // rewritten into the local store or presented as an executable vacancy.
        for value in [&native["retry-claim"],&legacy["retry-claim"]] {
            state.claims.clear();let record=wire::record(value.clone(),"retry-claim").unwrap();
            state.claims.insert(value["slot_digest"].as_str().unwrap().into(),record);
            let before=state.clone();
            let found=original_claim(&state,retry).unwrap().unwrap();
            assert_eq!(found["owner"],value["owner"]);assert_eq!(found["original_request_hex"],value["original_request_hex"]);
            let mut other=retry.clone();other["request_contract"]=json!("future-contract");
            assert_eq!(original_claim(&state,&other).unwrap().unwrap()["owner"],value["owner"]);
            assert_eq!(state,before);
        }
        state.claims.insert(native["retry-claim"]["slot_digest"].as_str().unwrap().into(),wire::record(native["retry-claim"].clone(),"retry-claim").unwrap());
        assert_eq!(original_claim(&state,retry),Err("retry_unverifiable"));
        state.claims.clear();state.legacy_links.push(native["legacy-principal-link"].clone());
        assert_eq!(original_claim(&state,retry),Err("retry_unverifiable"));
    }
}
