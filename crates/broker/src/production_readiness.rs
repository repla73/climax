//! Process-local, diagnostic-only facts owned by the selected-policy publisher.
//! Nothing here returns a Policy, permit, grant or transferable admission token.
use super::*;
use climax_host_channel::{Signed, online::Publication};

/// The protected domain successor requires the local policy revision to advance
/// on every security-state change, including trust, selection and quarantine.
/// Store/owner generation, signed selection and bounded trust metadata are also
/// explicit identity dimensions. Never hash/compare the full policy or retained
/// result/evidence history to decide whether an observation can reuse facts.
#[derive(PartialEq, Eq)]
struct SelectionKey {
    owner: Record,
    revision: u64,
    authority_generation: Option<String>,
    control_revision: Option<u64>,
    policy_digest: Option<String>,
    trust: Value,
    quarantine: bool,
    signed: Option<Signed>,
}
impl SelectionKey {
    fn from_retained(owner: &Record, policy: &Value) -> Result<Self> {
        let selected = &policy["selected"];
        Ok(Self {
            owner: owner.clone(),
            revision: uint(&policy["revision"])?,
            authority_generation: policy["trust"]["authority_generation"].as_str().map(str::to_owned),
            control_revision: selected["update"]["control_revision"].as_u64(),
            policy_digest: selected["update"]["policy_digest"].as_str().map(str::to_owned),
            trust: policy["trust"].clone(),
            quarantine: policy["quarantine"].as_bool().ok_or("schema_invalid")?,
            signed: if selected.is_null() { None } else {
                Some(serde_json::from_value(selected["signed"].clone()).map_err(err)?)
            },
        })
    }
}

struct VerifiedDiagnosticFacts {
    key: SelectionKey,
    acknowledged: Option<Signed>,
    control_revision: Option<u64>,
    policy_digest: Option<String>,
    ready: Result<()>,
}

/// Only the canonical broker owner publishes snapshots here, after protected
/// domain transactions. The physical reader gets the original full projection;
/// diagnostics get only facts verified at a changed selection/ack boundary.
pub(super) struct SelectedPolicy {
    owner: Record,
    value: Value,
    facts: Option<VerifiedDiagnosticFacts>,
    failure: Option<String>,
    application_pending: bool,
    invalidated: bool,
    #[cfg(test)]
    fact_builds: usize,
    #[cfg(test)]
    full_acknowledgement_comparisons: usize,
}
impl SelectedPolicy {
    pub(super) fn new(snapshot: &DomainState, acknowledged: Option<&Publication>) -> Result<Self> {
        let mut selected = Self {
            owner: snapshot.broker().clone(),
            value: snapshot.native_policy().ok_or("unready")?.clone(),
            facts: None,
            failure: None,
            application_pending: false,
            invalidated: false,
            #[cfg(test)]
            fact_builds: 0,
            #[cfg(test)]
            full_acknowledgement_comparisons: 0,
        };
        selected.refresh_facts(acknowledged);
        Ok(selected)
    }
    pub(super) fn value(&self) -> &Value { &self.value }

    pub(super) fn publish(&mut self, snapshot: &DomainState, acknowledged: Option<&Publication>) -> Result<()> {
        // Keep the old full projection semantics for the policy reader. Its
        // mutable time/offline evidence must not be replaced by diagnostic facts.
        self.owner = snapshot.broker().clone();
        self.value = snapshot.native_policy().ok_or("unready")?.clone();
        self.refresh_facts(acknowledged);
        self.application_pending = false;
        Ok(())
    }
    /// Only a completed application may suppress a redundant inventory synchronization.
    /// The caller verifies the signed action against the live store again before disclosure.
    pub(super) fn matches_applied(&self, snapshot: &DomainState, ack: &Publication) -> bool {
        if self.application_pending || self.invalidated || self.owner != *snapshot.broker() {
            return false;
        }
        let Some(policy) = snapshot.native_policy() else { return false; };
        policy["quarantine"] == false
            && policy["selected"]["update"]["mode"] == "online"
            && ack.policy.as_ref().is_some_and(|p| p == &policy["selected"]["policy"])
            && serde_json::to_value(&ack.update).is_ok_and(|signed| signed == policy["selected"]["signed"])
    }

    pub(super) fn begin_application(&mut self) {
        // A commit can precede a delayed/lost echo. Until the owner republishes
        // its resulting snapshot, readiness must not describe the old selection
        // as ready. Retain facts for an identical replay, without granting them.
        self.application_pending = true;
    }
    pub(super) fn invalidate(&mut self) {
        // Preserve the last acknowledged diagnostic identity in the reply, but
        // never treat its old positive result as current after a fence change.
        self.invalidated = true;
    }
    pub(super) fn observed(&mut self, acknowledged: Option<&Publication>) {
        // A completed authenticated observation may restore diagnostics after a
        // safe-update transition. An ordinary unchanged Probe does no work here.
        if self.invalidated && !self.application_pending {
            self.refresh_facts(acknowledged);
        }
    }
    fn refresh_facts(&mut self, acknowledged: Option<&Publication>) {
        let key = match SelectionKey::from_retained(&self.owner, &self.value) {
            Ok(key) => key,
            Err(error) => { self.facts = None; self.failure = Some(error); return; },
        };
        let acknowledgement = acknowledged.map(|p| &p.update);
        if !self.invalidated && self.facts.as_ref().is_some_and(|facts|
            facts.key == key && facts.acknowledged.as_ref() == acknowledgement) {
            return;
        }
        #[cfg(test)]
        { self.fact_builds += 1; }
        // Publication is supplied only by a completed authenticated apply/echo.
        // An identical signed replay has already passed the full apply verifier;
        // a changed policy cannot hide under an unchanged protected revision.
        let observed = acknowledged.and_then(|p| ipc::decode(&p.update.payload).ok());
        let ready = (|| -> Result<()> {
            crate::online::policy(&self.value)?;
            let ack = acknowledged.ok_or("policy_acknowledgement_pending")?;
            #[cfg(test)]
            { self.full_acknowledgement_comparisons += 1; }
            need(self.value["selected"]["signed"] == serde_json::to_value(&ack.update).map_err(err)?
                && self.value["selected"]["policy"] == json!(ack.policy),
                "policy_acknowledgement_pending")
        })();
        self.facts = Some(VerifiedDiagnosticFacts {
            key,
            acknowledged: acknowledgement.cloned(),
            control_revision: observed.as_ref().and_then(|u| u["control_revision"].as_u64()),
            policy_digest: observed.as_ref().and_then(|u| u["policy_digest"].as_str()).map(str::to_owned),
            ready,
        });
        self.failure = None;
        self.invalidated = false;
    }
    pub(super) fn observation(&self, q: &Value, binding: &Value,
        observation_current: bool, admission: Result<()>) -> Result<Value>
    {
        keys(q, &["schema", "token"])?;
        need(q["schema"] == READINESS_REQUEST, "readiness_schema")?;
        validate(&q["token"], "digest")?;
        let ready = (|| -> Result<()> {
            admission?;
            validate(&binding["release"], "digest")?;
            validate(&binding["activation_digest"], "digest")?;
            need(!self.application_pending, "policy_acknowledgement_pending")?;
            need(!self.invalidated, "policy_observation_stale")?;
            let facts = self.facts.as_ref().ok_or_else(||
                self.failure.clone().unwrap_or_else(|| "policy_unavailable".into()))?;
            facts.ready.clone()?;
            need(observation_current, "policy_observation_stale")
        })();
        let reason = ready.err().map(|error|
            if error.len() <= 80 && error.bytes().all(|c| c.is_ascii_lowercase() || c == b'_') {
                error
            } else { "native_readiness_unavailable".into() });
        let mut result = json!({"schema":"climax.host-readiness/1", "token":q["token"],
            "control_revision":self.facts.as_ref().and_then(|facts| facts.control_revision),
            "policy_digest":self.facts.as_ref().and_then(|facts| facts.policy_digest.as_deref()),
            "release_sha256":binding["release"], "activation_digest":binding["activation_digest"],
            "policy_ready":reason.is_none(), "reason":reason});
        {
            let version = self.value["session_continuity_version"].as_u64()
                .or_else(|| self.value["session_continuity_revision"].as_u64().map(|_| 1));
            result["continuity"] = json!({"version":version,
                "fence_revision":self.value["session_continuity_revision"],"target":self.value["trust"]["target"],
                "owner":{"broker_ref":self.owner.value()["ref"],"broker_generation":self.owner.value()["generation"],
                    "store_uuid":self.owner.value()["store_uuid"],"store_generation":self.owner.value()["store_generation"]}});
        }
        Ok(result)
    }
}

#[cfg(test)]
#[path = "production_readiness_tests.rs"]
mod tests;
