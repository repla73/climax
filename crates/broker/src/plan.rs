//! Host-local resolution and verification boundaries. Implementors are trusted
//! adapters; no implementation here authenticates a user or reads host resources.
use crate::decisions::{self as d, require};
use climax_contracts::{
    Result,
    canonical::{canonical, digest},
    schema::{Record, validate},
};
use serde_json::{Value, json};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedPlan {
    record: Record,
    request: Record,
    evidence: Option<climax_contracts::native::Record>,
    offline_caller: Option<climax_contracts::native::Record>,
}
impl ResolvedPlan {
    // M04 rehydration is crate-private and reconstructs the accepted M03 plan;
    // persisted snapshots never become fresh HostAuthority assertions.
    pub(crate) fn restore(record: Record, request: Record) -> Result<Self> {
        let p = record.value();
        let rebuilt = Self::resolve(
            request,
            &Resolution {
                operation_id: d::text(&p["operation_id"]).into(),
                identity: p["identity"].clone(),
                authority: p["authority"].clone(),
                components: p["components"].clone(),
                material_inputs: p["material_inputs"].clone(),
                executable_digests: d::arr(&p["invocation"]["commands"])
                    .iter()
                    .map(|c| d::text(&c["executable_digest"]).into())
                    .collect(),
                locks: json!([]),
                now_ms: p["created_ms"].as_i64().ok_or("quarantined")?,
            },
        )?;
        require(rebuilt.record == record, "quarantined")?;
        Ok(rebuilt)
    }
    pub(crate) fn restore_online(
        record: Record,
        request: Record,
        evidence: climax_contracts::native::Record,
    ) -> Result<Self> {
        let p = record.value();
        let r = Resolution {
            operation_id: d::text(&p["operation_id"]).into(),
            identity: p["identity"].clone(),
            authority: p["authority"].clone(),
            components: p["components"].clone(),
            material_inputs: p["material_inputs"].clone(),
            executable_digests: d::arr(&p["invocation"]["commands"])
                .iter()
                .map(|c| d::text(&c["executable_digest"]).into())
                .collect(),
            locks: json!([]),
            now_ms: d::num(&p["created_ms"]),
        };
        let restored = Self::resolve_online(
            climax_contracts::native::Record::decode(
                request.original_bytes(),
                "public-request",
                true,
            )?,
            &r,
            evidence,
        )?;
        require(restored.record == record, "quarantined")?;
        Ok(restored)
    }
    pub fn resolve_online(
        request: climax_contracts::native::Record,
        r: &Resolution,
        evidence: climax_contracts::native::Record,
    ) -> Result<Self> {
        Self::build_online(request, r, Some(evidence))
    }
    /// Final non-effecting candidate for exact-plan approval. It has no evidence
    /// and cannot be restored/admitted as a stored operation.
    pub fn candidate_online(
        request: climax_contracts::native::Record,
        r: &Resolution,
    ) -> Result<Self> {
        Self::build_online(request, r, None)
    }
    fn build_online(
        request: climax_contracts::native::Record,
        r: &Resolution,
        evidence: Option<climax_contracts::native::Record>,
    ) -> Result<Self> {
        use climax_contracts::native as n;
        require(
            request.definition() == "public-request"
                && request.value()["target_identity"] == r.identity,
            "binding_mismatch",
        )?;
        n::validate(&r.authority, "authority_snapshot")?;
        let q = request.value();
        let mut invocation = q["invocation"].clone();
        require(
            d::arr(&invocation["commands"]).len() == r.executable_digests.len(),
            "unready",
        )?;
        for (c, digest) in invocation["commands"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .zip(&r.executable_digests)
        {
            validate(&json!(digest), "digest")?;
            require(
                c["executable_digest"].is_null() || c["executable_digest"] == *digest,
                "binding_mismatch",
            )?;
            c["executable_digest"] = json!(digest);
        }
        let a = &r.authority;
        let b = &r.components["broker"];
        let bounds = d::intersect(
            &q["bounds"],
            &[
                a["entitlement"]["bounds"].clone(),
                a["local_ceiling"].clone(),
                a["workspace_ceiling"].clone(),
                a["run_as_ceiling"].clone(),
            ],
        )?;
        let record = n::Record::from_value(
            json!({"schema":"climax.plan/2","canonical":"climax-canonical-json/1","operation_id":r.operation_id,
            "retry":q["retry"],"request_fingerprint":n::digest_v2("request",q)?,"identity":r.identity,"invocation_digest":digest("invocation",&invocation)?,
            "invocation":invocation,"bounds":bounds,"authority":a,"owner":{"runtime":"climax-target","broker_ref":b["ref"],"broker_generation":b["generation"],"store_uuid":b["store_uuid"],"store_generation":b["store_generation"],"operation_id":r.operation_id},
            "components":r.components,"material_inputs":r.material_inputs,"created_ms":r.now_ms}),
            "plan",
        )?;
        crate::online::check_plan(record.value(), &r.identity, r.now_ms, true, true)?;
        Ok(Self {
            record: Record::from_native(record),
            request: Record::from_native(n::Record::from_value(q.clone(), "public-request")?),
            evidence,
            offline_caller: None,
        })
    }
    pub fn record(&self) -> &Record {
        &self.record
    }
    pub fn request(&self) -> &Record {
        &self.request
    }
    pub fn value(&self) -> &Value {
        self.record.value()
    }
    pub fn online_evidence(&self) -> Option<&climax_contracts::native::Record> {
        self.evidence.as_ref()
    }
    pub fn offline_caller(&self) -> Option<&climax_contracts::native::Record> {self.offline_caller.as_ref()}
    pub(crate) fn with_offline_caller(mut self,proof:Option<climax_contracts::native::Record>)->Result<Self>{
        require(proof.is_some()==(self.value()["authority"]["evidence_kind"]=="bounded_offline"),"binding_mismatch")?;
        self.offline_caller=proof;Ok(self)
    }
    pub fn lease_derivation(&self)->Result<Option<climax_contracts::native::Record>>{
        use climax_contracts::{native as n,canonical::unhex};
        if self.value()["authority"]["evidence_kind"]!="bounded_offline" {return Ok(None);}
        let envelope=self.evidence.as_ref().ok_or("authentication")?;
        let l=n::Record::decode(&unhex(envelope.value()["payload_hex"].as_str().ok_or("schema_invalid")?)?,"policy-lease",true)?;
        let a=&self.value()["authority"];
        Ok(Some(n::Record::from_value(json!({"schema":"climax.lease-derivation/1","lease_id":l.value()["id"],"lease_digest":n::digest_v2("policy-lease",l.value())?,
            "policy":a["policy"],"actor":a["actor"],"target":l.value()["target"],"entitlement":a["entitlement"],
            "binding":{"kind":"request","request_contract":"climax.public-request/2","request_digest":self.value()["request_fingerprint"]}}),"lease-derivation")?))
    }
    pub fn digest(&self) -> String {
        climax_contracts::wire::digest("plan", self.value()).expect("validated immutable plan")
    }
    pub fn resolve(request: Record, r: &Resolution) -> Result<Self> {
        require(request.definition() == "public-request", "schema_invalid")?;
        let q = request.value();
        validate(&r.identity, "identity")?;
        validate(&r.authority, "authority_snapshot")?;
        require(q["target_identity"] == r.identity, "stale_identity")?;
        require(
            q["retry"]["request_contract"] == q["schema"],
            "unsupported_version",
        )?;
        require(
            q["retry"]["principal"] == q["target_identity"]["principal"]
                && q["retry"]["scope"] == q["bounds"]["scope"],
            "binding_mismatch",
        )?;
        let mut invocation = q["invocation"].clone();
        require(
            d::arr(&invocation["commands"]).len() == r.executable_digests.len(),
            "unready",
        )?;
        for (c, artifact) in invocation["commands"]
            .as_array_mut()
            .expect("validated commands")
            .iter_mut()
            .zip(&r.executable_digests)
        {
            validate(&json!(artifact), "digest")?;
            require(
                c["executable_digest"].is_null() || c["executable_digest"] == *artifact,
                "binding_mismatch",
            )?;
            c["executable_digest"] = json!(artifact);
        }
        let a = &r.authority;
        let bounds = d::intersect(
            &q["bounds"],
            &[
                a["grant"]["ceiling"].clone(),
                a["local_ceiling"].clone(),
                a["workspace_ceiling"].clone(),
                a["run_as_ceiling"].clone(),
            ],
        )?;
        let broker = &r.components["broker"];
        let value = json!({
"schema":"climax.plan/1",
"canonical":"climax-canonical-json/1",
"operation_id":r.operation_id,
"retry":q["retry"],
"request_fingerprint":digest("request",
q)?,
"identity":r.identity,
"invocation_digest":digest("invocation",
&invocation)?,
"invocation":invocation,
"bounds":bounds,
"authority":a,
"owner":{
"runtime":"climax-target",
"broker_ref":broker["ref"],
"broker_generation":broker["generation"],
"store_uuid":broker["store_uuid"],
"store_generation":broker["store_generation"],
"operation_id":r.operation_id},
"components":r.components,
"material_inputs":r.material_inputs,
"created_ms":r.now_ms});
        let record = Record::from_value(value, "plan")?;
        // Semantic closure is checked before exposing an immutable candidate. Approval
        // is checked separately against the final digest, without a circular payload.
        d::check_plan(record.value(), &r.identity, r.now_ms, true, true)?;
        let request = Record::decode(&canonical(q)?, "public-request", true)?;
        Ok(Self {
            record,
            request,
            evidence: None,
            offline_caller: None,
        })
    }
}
/// Authenticated registry resolution. Values are schema-checked by the core;
/// executable digests are exact per-command observations, never caller defaults.
pub struct Resolution {
    pub operation_id: String,
    pub identity: Value,
    pub authority: Value,
    pub components: Value,
    pub material_inputs: Value,
    pub executable_digests: Vec<String>,
    pub locks: Value,
    pub now_ms: i64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckStage {
    Admission,
    Start,
    Recovery,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    Status,
    Cancel,
    Reconcile,
}
/// Fresh authenticated facts obtained under host serialization. The adapter must
/// establish authentication, grant/revocation and enrollment truth, time trust,
/// registry/profile qualification, exact artifacts/handles and lock fences. Fields
/// are NOT deserialized from ingress, Pi, coordinator or a public request.
pub struct CurrentFacts {
    pub identity: Value,
    pub authority: Value,
    pub components: Value,
    pub material_inputs: Value,
    pub locks: Value,
    pub now_ms: i64,
    pub trusted_time: bool,
    pub ready: bool,
    pub approval_plan_digest: Option<String>,
    pub delegation: Option<Record>,
    pub max_permit_lifetime_ms: i64,
}
/// Non-effecting host verifier seam. M08/M09/M12 must implement actual protected
/// evidence verification; M03 tests provide synthetic facts. Returning Ok is a
/// trusted assertion, and is never an endpoint exposed to a caller.
pub trait HostAuthority {
    /// Native process adapter supplies trustworthy time, never request fields.
    fn online_clock(&self) -> Result<climax_contracts::authorization::Time> {
        Err("current_policy_required")
    }

    fn authenticate_retry(&self, retry: &Record, original_request: &[u8]) -> Result<()>;
    fn resolve(&self, request: &Record) -> Result<Resolution>;
    fn current(
        &self,
        plan: &ResolvedPlan,
        locks: &Value,
        stage: CheckStage,
    ) -> Result<CurrentFacts>;
    fn authorize_control(&self, plan: &ResolvedPlan, action: Control) -> Result<()>;
    fn verify_evidence(&self, plan: &ResolvedPlan, evidence: &Record) -> Result<()>;
    /// Must compare original authenticated legacy bytes/domain, not a supplied hash.
    fn compare_legacy(&self, claim: &Record, original_request: &[u8]) -> Result<bool>;
    /// Must prove absence at the original endpoint/target under the committed
    /// recovery query+predicate, fence any in-flight old dispatch, and establish
    /// fresh retry authority for this exact actor. A missing row is never proof.
    fn verify_absence(&self, plan: &ResolvedPlan, proof: &RecoveryProof) -> Result<()>;
    fn authorize_retry_actor(&self, plan: &ResolvedPlan, actor: &str) -> Result<()>;
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryProof {
    pub owner: Value,
    pub plan_digest: String,
    pub attempt_id: String,
    pub actor: String,
    pub proof_ref: String,
    pub query_contract: Value,
    pub absent_predicate: Value,
}
pub(crate) fn verify(
    plan: &ResolvedPlan,
    locks: &Value,
    host: &impl HostAuthority,
    stage: CheckStage,
) -> Result<CurrentFacts> {
    let f = host.current(plan, locks, stage)?;
    let p = plan.value();
    if p["schema"] == "climax.plan/2" {
        require(
            f.trusted_time
                && f.ready
                && f.identity == p["identity"]
                && f.components == p["components"]
                && f.material_inputs == p["material_inputs"]
                && f.locks == *locks,
            "unready",
        )?;
        climax_contracts::authorization::check_native_plan(
            p,
            &f.identity,
            f.now_ms,
            true,
            f.approval_plan_digest.as_deref() == Some(plan.digest().as_str())
                || p["authority"]["entitlement"]["approval"] == "standing",
        )?;
        return Ok(f);
    }
    validate(&f.authority, "authority_snapshot")?;
    require(f.trusted_time, "unready")?;
    require(f.authority == p["authority"], "authority_denied")?;
    require(
        f.components == p["components"]
            && f.material_inputs == p["material_inputs"]
            && f.locks == *locks,
        "unready",
    )?;
    require(f.ready, "unready")?;
    validate(&json!(f.max_permit_lifetime_ms), "positive")?;
    let approved = f.approval_plan_digest.as_deref() == Some(plan.digest().as_str());
    d::check_plan(p, &f.identity, f.now_ms, true, approved)?;
    require(
        p["authority"]["grant"]["issuer"] == p["authority"]["membership_authority"],
        "authority_denied",
    )?;
    if p["authority"]["membership_mode"] == "coordinated" {
        let delegation = f.delegation.as_ref().ok_or("authority_denied")?;
        require(delegation.definition() == "delegation", "schema_invalid")?;
        require(
            delegation.value()["evidence_ref"] == p["authority"]["delegation_ref"],
            "binding_mismatch",
        )?;
        d::delegation_decision(
            delegation.value(),
            p,
            f.now_ms,
            true,
            d::text(&p["authority"]["membership_authority"]),
            d::text(&f.identity["membership_generation"]),
        )?;
    } else {
        require(f.delegation.is_none(), "authority_denied")?;
    }
    Ok(f)
}
