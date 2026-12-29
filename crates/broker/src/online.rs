//! Native admission in the existing broker domain; no second operation store.
use crate::decisions::{self as d, require};
pub use climax_contracts::authorization::check_native_plan as check_plan;
use climax_contracts::{Result, authorization as az, native as n};
use serde_json::Value;

use crate::{
    broker::{Admission, Broker, IssuedPermit},
    plan::{CheckStage, CurrentFacts, Resolution, ResolvedPlan},
    store::{Attempt, DomainStore, Operation},
};
use climax_contracts::{
    canonical::{hex, raw_digest, unhex},
    wire,
};
use climax_host_channel::{Signed, SigningKey, online::Publication, transport::AuthenticatedPeer};
use serde_json::json;
const UPDATE: &str = "climax.control-policy-update/1";
#[path = "retained_sessions.rs"]
mod retained;
/// A current, independently authenticated read must name both the original
/// run/call commitment and its exact terminal verdict. No delivery inference.
pub(crate) fn verify_home_release(op: &Operation, e: &Value, q: &Value) -> Result<()> {
    let plan = op.plan().value();
    let initial = &plan["authority"]["actor"];
    require(plan["authority"]["evidence_id"].as_str().is_some_and(|id|id.starts_with(n::HOME_CALL))
        && initial["application"]["id"].is_string()
        && e["actor"]["application"]["id"] == initial["application"]["id"]
        && e["actor"]["subject"] == initial["subject"]
        && e["id"] == format!("{}{}", n::HOME_RELEASE, op.plan().digest()), "authentication")?;
    require(n::home_release(q) && q["owner"] == plan["owner"], "binding_mismatch")?;
    // Pi knows the call reference and terminal digest. Only Home has the
    // per-run preimage until its release CAS commits. Use the same canonical
    // JSON string digest as Home, then bind that commitment to this call.
    let (reference, secret) = d::text(&q["auth_evidence_ref"]).split_once('.').ok_or("authentication")?;
    let hex = |s: &str| s.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase());
    require(reference.strip_prefix("pih-").is_some_and(|s| s.len()==64 && hex(s))
        && secret.len()==48 && hex(secret), "authentication")?;
    let commitment = raw_digest(format!(r#""{secret}""#).as_bytes());
    let digest = raw_digest(format!("{reference}.{commitment}").as_bytes());
    let verdict = crate::native_inspection::settlement_verdict(op)?;
    require(n::home_call(&op.plan().request().value()["retry"]) == Some(&digest[..48])
        && verdict["state"] == "quiescent"
        && q["request_id"] == format!("{}{}", n::HOME_RELEASE, d::text(&verdict["settlement_digest"])),
        "binding_mismatch")
}

fn uint(v: &Value) -> Result<u64> {
    v.as_u64().ok_or("schema_invalid")
}
fn trust_key(p: &Value) -> Result<Vec<u8>> {
    unhex(
        p["trust"]["public_key_hex"]
            .as_str()
            .ok_or("authentication")?,
    )
}
pub(crate) fn validate_selected(p: &Value) -> Result<()> {
    verified_selected_policy(p).map(|_| ())
}
// Share the constructed policy only within this complete verification scope.
// Effect admissions still enter this verifier afresh; diagnostic retention is
// private to the production readiness owner and cannot supply an az::Policy.
fn verified_selected_policy(p: &Value) -> Result<Option<az::Policy>> {
    let s = &p["selected"];
    let t = &p["trust"];
    let signed: Signed =
        serde_json::from_value(s["signed"].clone()).map_err(|_| "schema_invalid")?;
    let u: Value = signed.verify(UPDATE, &trust_key(p)?)?;
    climax_host_channel::online::validate_update(&u)?;
    require(
        u == s["update"]
            && u["schema"] == UPDATE
            && u["semantics"] == "climax.authorization/1"
            && u["authority_id"] == t["authority_id"]
            && u["authority_generation"]
                .as_u64()
                .map(|v| v.to_string())
                .as_deref()
                == t["authority_generation"].as_str()
            && u["host"] == t["target"]
            && u["observed_ceiling_digest"] == t["enrollment_ceiling_digest"],
        "binding_mismatch",
    )?;
    require(
        uint(&u["control_revision"])? > 0 && u["maintenance"].is_boolean(),
        "schema_invalid",
    )?;
    if !s["policy"].is_null() {
        #[cfg(test)]
        SELECTED_POLICY_CONSTRUCTIONS.with(|count| count.set(count.get() + 1));
        let policy = az::Policy::new(s["policy"].clone())?;
        require(
            policy.value()["installation"]["signing_key"] == json!(trust_key(p)?)
                && policy.value()["installation"]["mode"] == u["mode"]
                && policy.identity()["policy_digest"] == u["policy_digest"]
                && policy.identity()["authority_id"] == u["authority_id"]
                && policy.identity()["authority_generation"] == t["authority_generation"]
                && policy.identity()["control_revision"].as_str()
                    == Some(uint(&u["control_revision"])?.to_string().as_str()),
            "binding_mismatch",
        )?;
        Ok(Some(policy))
    } else {
        require(u["maintenance"] == true, "incomplete_policy")?;
        Ok(None)
    }
}
#[cfg(test)]
std::thread_local! {
    static SELECTED_POLICY_CONSTRUCTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
#[cfg(test)]
pub(crate) fn selected_policy_constructions() -> usize {
    SELECTED_POLICY_CONSTRUCTIONS.with(std::cell::Cell::get)
}
pub(crate) fn policy(p: &Value) -> Result<az::Policy> {
    let policy = verified_selected_policy(p)?;
    require(
        p["quarantine"] == false
            && p["selected"]["update"]["maintenance"] == false
            && p["selected"]["update"]["mode"] == "online",
        "unready",
    )?;
    policy.ok_or("incomplete_policy")
}
pub(crate) fn profile<'a>(p: &'a Value, i: &Value) -> Result<&'a Value> {
    require(
        i["policy_epoch"].as_str() == Some(uint(&p["revision"])?.to_string().as_str()),
        "stale_policy",
    )?;
    let matches: Vec<_> = p["profiles"]
        .as_array()
        .ok_or("schema_invalid")?
        .iter()
        .filter(|r| {
            [
                "host_ref",
                "host_generation",
                "workspace",
                "run_as",
                "profile",
                "broker",
            ]
            .iter()
            .all(|k| r["identity"][*k] == i[*k])
        })
        .collect();
    require(matches.len() == 1, "unready")?;
    Ok(matches[0])
}
pub(crate) fn evidence(p: &Value, envelope: &n::Record, time: az::Time) -> Result<n::Record> {
    require(
        time.now_ms >= uint(&p["last_now_ms"])? && time.skew_ms <= 60_000,
        "untrusted_time",
    )?;
    let policy = policy(p)?;
    let t = &p["trust"];
    let e = climax_host_channel::verify_native(
        envelope,
        "online-authorization",
        d::text(&t["key_ref"]),
        &trust_key(p)?,
    )?;
    require(
        e.value()["policy"] == *policy.identity() && e.value()["target"] == t["target"],
        "stale_policy",
    )?;
    let v = &e.value()["validity"];
    let start = uint(&v["not_before_ms"])?;
    let end = uint(&v["expires_ms"])?;
    require(
        end.checked_sub(start).is_some_and(|d| d <= 60_000),
        "expired",
    )?;
    time.contains(start, end)?;
    Ok(e)
}
/// Actual host registries/material preparation remain trusted adapters. They
/// return local resources only; policy/actor/entitlement are resolved below.
pub trait Resources {
    fn authorize_retry(&self, _: &ResolvedPlan, _: &str) -> Result<()> {
        Err("authority_denied")
    }
    fn resolve(&self, request: &n::Record) -> Result<Resolution>;
    fn current(
        &self,
        plan: &ResolvedPlan,
        locks: &Value,
        stage: CheckStage,
    ) -> Result<CurrentFacts>;
}
pub(crate) fn current(
    p: &Value,
    op: &Operation,
    resources: &impl Resources,
    time: az::Time,
) -> Result<CurrentFacts> {
    let plan = op.plan();
    let v = plan.value();
    let a = &v["authority"];
    time.within_plan(v)?;
    if a["evidence_kind"]=="bounded_offline" {
        crate::offline::verify_plan(p,plan,time)?;
    } else {
    let envelope = plan.online_evidence().ok_or("authentication")?;
    let e = evidence(p, envelope, time)?;
    n::bind_online(
        &e,
        &n::Record::decode(plan.request().original_bytes(), "public-request", true)?,
        &n::Record::decode(plan.record().original_bytes(), "plan", true)?,
    )?;
    let selected = policy(p)?;
    let profile = profile(p, &v["identity"])?;
    let decision = selected.authorize(az::Input {
        actor: &a["actor"],
        action: "execution.submit",
        resource: &e.value()["resource"],
        history: None,
        execution: Some(az::Execution {
            target: &e.value()["target"],
            bounds: &v["bounds"],
        }),
        time,
    })?;
    require(
        decision.entitlement.as_ref() == Some(&a["entitlement"]),
        "authority_denied",
    )?;
    for (key, field) in [
        ("local_ceiling", "ceiling"),
        ("workspace_ceiling", "workspace_ceiling"),
        ("run_as_ceiling", "run_as_ceiling"),
    ] {
        require(a[key] == profile[field], "host_ceiling")?;
    }
    check_plan(
        v,
        &v["identity"],
        time.now_ms.try_into().map_err(|_| "untrusted_time")?,
        true,
        e.value()["binding"]["kind"] == "plan",
    )?;
    }
    let f = resources.current(plan, &op.t0().value()["locks"], CheckStage::Start)?;
    require(
        f.trusted_time
            && f.ready
            && f.identity == v["identity"]
            && f.components == v["components"]
            && f.material_inputs == v["material_inputs"]
            && f.locks == op.t0().value()["locks"]
            && f.now_ms == i64::try_from(time.now_ms).map_err(|_| "untrusted_time")?,
        "unready",
    )?;
    Ok(f)
}
pub(crate) fn lookup(s: &crate::store::DomainState, retry: &Value, raw: &[u8]) -> Result<Value> {
    require(s.fence_complete, "retry_unverifiable")?;
    let slots = climax_contracts::migration::reservation_slots(retry,&s.legacy_links)?;
    // The protected store already verifies every actual key against its claim.
    // Only the exact requested slots can match this oracle lookup. Committing
    // the whole retained collection here would make unrelated results consume
    // the canonical wire limit and block future status and admission.
    let claims = slots.iter().filter_map(|slot|s.claims.get(slot))
        .map(|record|record.value().clone()).collect::<Vec<_>>();
    let fence = json!({"schema":"climax.retry-fence/1","links_digest":n::digest_v2("retry-links",&json!(s.legacy_links))?,
        "claims_digest":n::digest_v2("retry-claims",&json!(claims))?,"coverage":"complete"});
    climax_contracts::migration::oracle(
        retry,
        raw,
        &s.legacy_links,
        &claims,
        Some(&fence),
        &["climax.public-request/1", "climax.public-request/2"],
        d::text(&s.broker.value()["store_uuid"]),
    )
}
pub(crate) fn historical_lookup(
    s: &crate::store::DomainState,
    retry: &Value,
    raw: &[u8],
) -> Result<Option<Admission>> {
    if s.native_policy.is_none() {
        return Ok(None);
    }
    let answer = lookup(s, retry, raw)?;
    if answer["result"] == "existing" {
        let claim = s
            .claims
            .values()
            .find(|c| c.value()["owner"] == answer["owner"])
            .ok_or("retry_unverifiable")?;
        return Ok(Some(Admission::Existing {
            claim: claim.clone(),
            disposition: if claim.value()["kind"] == "foreign_tombstone" {
                "route_foreign_owner"
            } else {
                "reference_original_owner"
            },
        }));
    }
    Err("native_policy_selected")
}
impl<S: DomainStore> Broker<S> {
    /// Signature/recipient checks and application are serialized with T0/T1.
    /// An acknowledgement is signed only after the store's protected commit.
    pub fn apply_online_policy(
        &mut self,
        revision: u64,
        publication: &Publication,
        peer: &AuthenticatedPeer,
        host_key: &SigningKey,
        time: az::Time,
    ) -> Result<Signed> {
        self.apply_native_policy(revision,publication,None,peer,host_key,time)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn apply_native_policy(&mut self,revision:u64,publication:&Publication,lease:Option<&n::Record>,peer:&AuthenticatedPeer,host_key:&SigningKey,time:az::Time)->Result<Signed>{
        self.apply_native_policy_with_resolution(revision, publication, lease, peer, host_key, time, None)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn apply_native_policy_with_resolution(&mut self,revision:u64,publication:&Publication,lease:Option<&n::Record>,peer:&AuthenticatedPeer,host_key:&SigningKey,time:az::Time,
        resolution: Option<(&climax_host_channel::continuity::Query, &Signed)>) -> Result<Signed> {
        self.apply_native_policy_with_required_continuity(revision, publication, lease, peer, host_key, time, resolution, None)
    }
    /// Explicit installed migration requirement. The original API retains its
    /// legacy behavior; no unverified wire enum authorizes a positive write.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_native_policy_with_required_continuity(&mut self,revision:u64,publication:&Publication,lease:Option<&n::Record>,peer:&AuthenticatedPeer,host_key:&SigningKey,time:az::Time,
        resolution: Option<(&climax_host_channel::continuity::Query, &Signed)>, required: Option<u8>) -> Result<Signed> {
        require(required.is_none() || required == Some(3), "unsupported_continuity_requirement")?;
        let resolution = resolution.map(|(query, answer)|
            retained::VerifiedRenewalResolution::verify(self, publication, peer, query, answer, time)).transpose()?;
        // An authenticated exact policy replay only replaces bounded renewable
        // evidence. It never appends a second copy of the same security policy.
        let state=self.store().snapshot()?;
        // Maintenance/offline selections must still cross the normal signed
        // verifier and atomically propagate their negative lifecycle effects.
        // They cannot supply a positive online continuation fact.
        let lifecycle_closure = publication.policy.as_ref().is_none_or(|p|
            p["installation"]["mode"] != "online" || p["installation"]["maintenance"] == true);
        // Negative lifecycle selections still commit revocation/maintenance.
        // They never satisfy positive indexed readiness. Check before mutation.
        if required == Some(3) && !lifecycle_closure {
            require(resolution.as_ref().is_some_and(|proof|
                proof.version() == 3 && proof.fence_revision().is_some()), "indexed_continuity_required")?;
        }
        require(state.native_policy().is_none_or(|p| p.get("session_continuity_revision").is_none())
            || resolution.is_some() || lifecycle_closure, "session_continuity_required")?;
        require(state.revision()==revision,"invalid_transition")?;
        let current=state.native_policy().ok_or("not_initialized")?;
        require(publication.schema=="climax.online-policy-publication/1" && publication.channel_binding==peer.binding()
            && current["trust"]["channel_fingerprint"]==peer.fingerprint(),"authentication")?;
        let update:Value=publication.update.verify(UPDATE,&trust_key(current)?)?;
        let selected=json!({"update":update,"signed":publication.update,"policy":publication.policy});
        if lease.is_some() && current["selected"]==selected {
            if update["mode"]=="bounded_offline" && update["maintenance"]==false {
                self.select_offline_lease(revision,lease.ok_or("lease_required")?,peer,time)?;
            } else {require(lease.is_none(),"binding_mismatch")?;}
            require(time.now_ms>=uint(&current["last_now_ms"])?,"untrusted_time")?;
            return host_key.sign("climax.control-host-application/1",&json!({"schema":"climax.host-application/1",
                "authority_id":update["authority_id"],"authority_generation":update["authority_generation"],"target":update["host"],
                "revision":update["control_revision"],"digest":raw_digest(&publication.update.payload),
                "observed_ms":time.now_ms.saturating_sub(time.skew_ms),"expires_ms":time.now_ms+30_000}));
        }
        let application=self.store_mut().transaction(revision,|s|{
            let p=s.native_policy.as_mut().ok_or("not_initialized")?;
            require(publication.schema=="climax.online-policy-publication/1" && publication.channel_binding==peer.binding()
                && p["trust"]["channel_fingerprint"]==peer.fingerprint(),"authentication")?;
            let update:Value=publication.update.verify(UPDATE,&trust_key(p)?)?;
            let selected=json!({"update":update,"signed":publication.update,"policy":publication.policy});
            let old=p["selected"].clone();p["selected"]=selected;
            let verified_policy=verified_selected_policy(p)?;
            let mut continuity_changed = false;
            if let Some(revision) = resolution.as_ref().and_then(|proof| proof.fence_revision()) {
                if p.get("session_continuity_revision").is_none() {
                    p["session_continuity_revision"] = json!(revision);
                    continuity_changed = true;
                } else { require(p["session_continuity_revision"] == revision, "stale_policy")?; }
                // The signed observation's admitted semantic version is sticky
                // across checkpoints; only explicit forward adoption is valid.
                if let Some(version) = resolution.as_ref().map(|proof| proof.version()).filter(|version| *version >= 2) {
                    let old_version = p.get("session_continuity_version").and_then(Value::as_u64).unwrap_or(1);
                    require(u64::from(version) >= old_version, "unsupported_downgrade")?;
                    if u64::from(version) != old_version { p["session_continuity_version"] = json!(version);continuity_changed = true; }
                }
            }
            if required == Some(3) && !lifecycle_closure {
                let proof = resolution.as_ref().ok_or("indexed_continuity_required")?;
                require(p["session_continuity_version"] == 3
                    && p["session_continuity_revision"].as_u64() == proof.fence_revision(), "indexed_continuity_required")?;
            }
            if update["mode"]=="bounded_offline" && update["maintenance"]==false {
                crate::offline::validate_renewal(p,lease.ok_or("lease_required")?,time)?;
            }else{require(lease.is_none(),"binding_mismatch")?;}
            if !old.is_null(){require(old["update"]==update || uint(&update["control_revision"])? >uint(&old["update"]["control_revision"])?,"publication_conflict")?;}
            require(time.now_ms>=uint(&p["last_now_ms"])?,"untrusted_time")?;
            p["last_now_ms"]=json!(time.now_ms);
            if old!=p["selected"] || continuity_changed {crate::host_admin::bump(p)?;}
            let new_policy=if update["maintenance"]==false{verified_policy}else{None};
            // Only actual loss of applicable authority cancels running work.
            // Evidence expiry or an unrelated revision is not revocation.
            for op in s.operations.values_mut().filter(|o|o.plan().value()["schema"]=="climax.plan/2" && !o.terminal()) {
                let v=op.plan().value();
                let cancel_on_revoke = v["bounds"]["interruption"] == "cancel_on_revoke";
                let revoked = match new_policy.as_ref() {
                    Some(policy) => !retained::retained_authorized(policy, op, p, resolution.as_ref(), time)?,
                    None => true,
                };
                if revoked && cancel_on_revoke {op.cancel_requested=true;op.retry_actor=None;}
            }
            Ok(json!({"schema":"climax.host-application/1","authority_id":update["authority_id"],"authority_generation":update["authority_generation"],
                "target":update["host"],"revision":update["control_revision"],"digest":raw_digest(&publication.update.payload),
                "observed_ms":time.now_ms.saturating_sub(time.skew_ms),"expires_ms":time.now_ms+30_000}))
        })?;
        if let Some(lease)=lease {
            *self.offline_runtime.lock().map_err(|_|"unready")?=None;
            self.select_offline_lease(self.store().snapshot()?.revision(),lease,peer,time)?;
        }else{*self.offline_runtime.lock().map_err(|_|"unready")?=None;}
        let signed = host_key.sign("climax.control-host-application/1", &application)?;
        if let Some(proof) = &resolution { self.continuity_floor = self.continuity_floor.max(proof.floor_sequence()); }
        Ok(signed)
    }
    pub fn admit_online(
        &mut self,
        revision: u64,
        retry: &n::Record,
        original: &[u8],
        envelope: &n::Record,
        resources: &impl Resources,
        time: az::Time,
    ) -> Result<Admission> {
        self.admit_online_inner(revision, retry, original, envelope, None, None, resources, time)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn admit_approved_online(
        &mut self,
        revision: u64,
        retry: &n::Record,
        original: &[u8],
        envelope: &n::Record,
        approved: &n::Record,
        resources: &impl Resources,
        time: az::Time,
    ) -> Result<Admission> {
        require(approved.definition() == "plan", "schema_invalid")?;
        self.admit_online_inner(
            revision,
            retry,
            original,
            envelope,
            Some(approved),
            None,
            resources,
            time,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn admit_online_inner(
        &mut self,
        revision: u64,
        retry: &n::Record,
        original: &[u8],
        envelope: &n::Record,
        approved: Option<&n::Record>,
        caller: Option<&n::Record>,
        resources: &impl Resources,
        time: az::Time,
    ) -> Result<Admission> {
        require(retry.definition() == "retry_identity", "schema_invalid")?;
        let fresh=self.current_execution_view(time)?;
        self.store_mut().transaction(revision,|s|{
            let p=&fresh;
            let mut e=if let Some(proof)=caller {crate::offline::authenticate_submission(p,envelope,proof,time)?}else{evidence(p,envelope,time)?.value().clone()};
            require(e["actor"]["subject"]==retry.value()["principal"],"authentication")?;
            az::Policy::new(p["selected"]["policy"].clone())?.actor(&e["actor"],time)?;
            // Native and legacy union lookup precedes new request/plan decoding.
            let answer=lookup(s,retry.value(),original)?;
            if answer["result"]=="existing" {
                let claim=s.claims.values().find(|c|c.value()["owner"]==answer["owner"]).ok_or("retry_unverifiable")?;
                return Ok(Admission::Existing{claim:claim.clone(),disposition:if claim.value()["kind"]=="foreign_tombstone"{"route_foreign_owner"}else{"reference_original_owner"}});
            }
            let request=n::Record::decode(original,"public-request",false)?;let q=request.value();
            if caller.is_some(){crate::offline::authorize_submission(p,&mut e,&request,time)?;}
            require(q["retry"]==*retry.value() && n::digest_v2("request",q)?==e["binding"]["request_digest"]
                && e["action"]=="execution.submit","binding_mismatch")?;
            let id=e["id"].as_str().unwrap_or_default();
            let managed=n::home_call(&q["retry"]).is_some();
            require(!id.starts_with(n::HOME_RELEASE) && managed==id.starts_with(n::HOME_CALL),
                "binding_mismatch")?;
            if managed {
                require(caller.is_none() && approved.is_none() && e["binding"]["kind"]=="request"
                    && e["actor"]["application"]["id"].is_string(),"authentication")?;
                require(s.operations().values().filter(|op|s.home_pending(op)).count()
                    < crate::execution_diagnostic::MAX_RESULTS,"capacity_refused")?;
            }
            let mut r=resources.resolve(&request)?;
            let local=profile(p,&r.identity)?;
            require(r.identity==q["target_identity"] && r.components["broker"]==*s.broker.value()
                && r.now_ms==i64::try_from(time.now_ms).map_err(|_|"untrusted_time")?,"stale_identity")?;
            let decision=az::Policy::new(p["selected"]["policy"].clone())?.authorize(az::Input{actor:&e["actor"],action:"execution.submit",resource:&e["resource"],history:None,
                execution:Some(az::Execution{target:&e["target"],bounds:&q["bounds"]}),time})?;
            require(decision.entitlement.as_ref()==Some(&e["entitlement"]),"authority_denied")?;
            r.authority=json!({"policy":e["policy"],"actor":e["actor"],"entitlement":e["entitlement"],
                "local_ceiling":local["ceiling"],"workspace_ceiling":local["workspace_ceiling"],"run_as_ceiling":local["run_as_ceiling"],
                "approval_evidence_ref":if e["approval"]=="exact_plan"{e["id"].clone()}else{Value::Null},"delegation_ref":null,
                "evidence_kind":if caller.is_some(){"bounded_offline"}else{"online"},"evidence_id":e["id"],"max_authority_lifetime_ms":e["maximum_lifetime_ms"].as_u64().unwrap_or(60_000),"max_clock_skew_ms":time.skew_ms});
            if let Some(approved)=approved {
                let p=approved.value();
                require(e["binding"]["kind"]=="plan" && n::digest_v2("plan",p)?==e["binding"]["plan_digest"],"binding_mismatch")?;
                require(d::num(&p["created_ms"])<=r.now_ms && p["authority"]["max_clock_skew_ms"].as_u64()==Some(time.skew_ms),"untrusted_time")?;
                r.operation_id=d::text(&p["operation_id"]).into();r.now_ms=d::num(&p["created_ms"]);
            }
            let plan=ResolvedPlan::resolve_online(request,&r,envelope.clone())?.with_offline_caller(caller.cloned())?;
            if caller.is_none(){n::bind_online(&n::Record::from_value(e.clone(),"online-authorization")?,&n::Record::decode(plan.request().original_bytes(),"public-request",true)?,&n::Record::decode(plan.record().original_bytes(),"plan",true)?)?;}
            let owner=plan.value()["owner"].clone();let id=d::text(&owner["operation_id"]).to_owned();
            require(!s.operations.contains_key(&id), "retry_conflict")?;
            if caller.is_none(){require(p["evidence_owners"].get(d::text(&e["id"])).is_none(),"replay")?;}
            s.require_physical_slot(&plan, None)?;
            let slot=climax_contracts::migration::slot(retry.value())?;
            let t0=wire::record(json!({"schema":"climax.t0/2","owner":owner,"retry_slot":slot,"request_fingerprint":plan.value()["request_fingerprint"],
                "plan_digest":plan.digest(),"invocation_digest":plan.value()["invocation_digest"],"identity":plan.value()["identity"],"sequence":s.sequence()?,
                "status":"reserved","locks":r.locks,"authority_evidence_digest":n::digest_v2("authority-evidence",envelope.value())?,"lease_derivation_digest":plan.lease_derivation()?.map(|d|n::digest_v2("lease-derivation",d.value())).transpose()?}),"t0")?;
            let op=Operation{plan,t0,attempts:vec![],prestart:None,settlement:None,cancel_requested:false,retry_actor:None};
            current(&fresh,&op,resources,time)?;
            let claim=wire::record(json!({"schema":"climax.retry-claim/2","kind":"local_owner","retry":retry.value(),"slot_digest":slot,
                "request_fingerprint":op.plan().value()["request_fingerprint"],"original_request_hex":hex(op.plan().request().original_bytes()),"comparison":"exact_bytes",
                "legacy_digest_domain":null,"owner":owner,"source_route_generation":op.plan().value()["identity"]["broker"]["generation"],"source":null,"terminal_projection":null,"runnable":false}),"retry-claim")?;
            for alias in answer["required_reservations"].as_array().ok_or("retry_unverifiable")? {
                require(s.retry_aliases.insert(d::text(alias).into(),slot.clone()).is_none(),"retry_conflict")?;
            }
            let digest=op.plan().digest();s.claims.insert(slot,claim);s.operations.insert(id,op);
            let p=s.native_policy.as_mut().unwrap();if caller.is_none(){p["evidence_owners"][d::text(&e["id"])]=owner.clone();}p["last_now_ms"]=json!(time.now_ms);
            Ok(Admission::Reserved{owner,plan_digest:digest})
        })
    }
    #[allow(clippy::too_many_arguments)]
    pub fn issue_online(
        &mut self,
        revision: u64,
        owner: &Value,
        attempt_id: &str,
        nonce: &str,
        expires_ms: u64,
        resources: &impl Resources,
        time: az::Time,
    ) -> Result<IssuedPermit> {
        self.issue_online_as(
            revision, owner, attempt_id, nonce, expires_ms, None, resources, time,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn issue_online_retry(
        &mut self,
        revision: u64,
        owner: &Value,
        attempt_id: &str,
        nonce: &str,
        expires_ms: u64,
        actor: &str,
        resources: &impl Resources,
        time: az::Time,
    ) -> Result<IssuedPermit> {
        self.issue_online_as(
            revision,
            owner,
            attempt_id,
            nonce,
            expires_ms,
            Some(actor),
            resources,
            time,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn issue_online_as(
        &mut self,
        revision: u64,
        owner: &Value,
        attempt_id: &str,
        nonce: &str,
        expires_ms: u64,
        actor: Option<&str>,
        resources: &impl Resources,
        time: az::Time,
    ) -> Result<IssuedPermit> {
        climax_contracts::schema::validate(&json!(attempt_id), "id")?;
        climax_contracts::schema::validate(&json!(nonce), "id")?;
        let fresh=self.current_execution_view(time)?;
        self.store_mut().transaction(revision,|s|{
            let op=s.operation(owner)?;
            require(op.plan().value()["schema"]=="climax.plan/2" && !op.terminal() && op.prestart.is_none() && !op.cancel_requested,"invalid_transition")?;
            s.require_physical_slot(op.plan(), Some(owner))?;
            if op.attempts.is_empty(){require(actor.is_none(),"authority_denied")?;}
            else{
                require(op.retry_actor.as_deref().is_some() && op.retry_actor.as_deref()==actor,"outcome_unknown")?;
                resources.authorize_retry(op.plan(),actor.ok_or("authority_denied")?)?;
            }
            require(!s.nonces.contains(nonce) && !s.attempt_ids.contains(attempt_id),"replay")?;
            let facts=current(&fresh,op,resources,time)?;
            let e=if op.plan().value()["authority"]["evidence_kind"]=="bounded_offline" {climax_host_channel::offline::lease(&fresh,op.plan().online_evidence().unwrap(),time)?} else {evidence(&fresh,op.plan().online_evidence().unwrap(),time)?};
            let mut max=uint(&e.value()["validity"]["expires_ms"])?.min(uint(&op.plan().value()["authority"]["actor"]["credential_expires_ms"])?);
            if op.plan().value()["bounds"]["lifetime"]["kind"]=="bounded" {
                max=max.min(uint(&op.plan().value()["bounds"]["lifetime"]["deadline_ms"])?);
            }
            require(facts.max_permit_lifetime_ms>0 && expires_ms.checked_sub(time.now_ms).is_some_and(|v|v<=facts.max_permit_lifetime_ms as u64),"expired")?;
            require(expires_ms<=max && expires_ms>time.now_ms && expires_ms-time.now_ms<=30_000
                && time.now_ms.checked_add(2*time.skew_ms).is_some_and(|n|n<expires_ms),"expired")?;
            let plan=op.plan.clone();let t0=op.t0.clone();
            let permit=wire::record(json!({"schema":"climax.t1/2","owner":owner,"t0_sequence":t0.value()["sequence"],"sequence":s.sequence()?,
                "plan_digest":plan.digest(),"invocation_digest":plan.value()["invocation_digest"],"identity":plan.value()["identity"],"attempt_id":attempt_id,
                "nonce":nonce,"endpoint":d::endpoint(plan.value()),"not_before_ms":time.now_ms,"expires_ms":expires_ms,
                "authority_evidence_digest":t0.value()["authority_evidence_digest"],"lease_derivation_digest":t0.value()["lease_derivation_digest"]}),"t1")?;
            d::bind_permit(t0.value(),permit.value(),plan.value())?;
            s.nonces.insert(nonce.into());s.attempt_ids.insert(attempt_id.into());
            s.operation_mut(owner)?.attempts.push(Attempt{permit:permit.clone(),consumption:None,receipt:None,settlement:None,recoveries:vec![]});
            s.operation_mut(owner)?.retry_actor=None;
            s.native_policy.as_mut().unwrap()["last_now_ms"]=json!(time.now_ms);
            Ok(IssuedPermit{record:permit,plan,t0})
        })
    }
}
impl<S: DomainStore> Broker<S> {
    /// Internal protected host-channel projection of immutable history. This
    /// contains no command/output or permission and cannot initiate an operation.
    pub fn operation_context(
        &self,
        owner: &Value,
        key: &SigningKey,
        time: az::Time,
    ) -> Result<Signed> {
        let state = self.store().snapshot()?;
        let (initiator, target, workspace, plan_digest) = match state.operation(owner) {
            Ok(op) => {
                let i=&op.plan().value()["identity"];
                let target=json!({"host_ref":i["host_ref"],"host_generation":i["host_generation"],
                    "broker_ref":i["broker"]["ref"],"broker_generation":i["broker"]["generation"]});
                (i["principal"].clone(),target,workspace_resource(i),json!(op.plan().digest()))
            }
            Err(error) => {
                let result=state.diagnostic(owner).ok_or(error)?;
                (result["initiator"].clone(),result["target"].clone(),
                    (!result["workspace"].is_null()).then(||result["workspace"].clone()),
                    result["plan_digest"].clone())
            }
        };
        key.sign(climax_host_channel::online::HISTORY_DOMAIN,
            &json!({"schema":"climax.operation-context/1","owner":owner,"initiator":initiator,
                "target":target,"workspace":workspace,"plan_digest":plan_digest,
                "not_before_ms":time.now_ms.checked_sub(time.skew_ms).ok_or("untrusted_time")?,
                "expires_ms":time.now_ms+30_000}))
    }
    /// Current disclosure/control checks always use the original stored owner and
    /// initiator. Cancellation records its administrator without relabelling either.
    /// Authenticate recovery against the fresh issuer view without selecting it
    /// as this host's durable dispatch policy. Only an existing exact owner may
    /// be addressed; a preview is never a new operation, receipt or grant.
    #[allow(clippy::too_many_arguments)]
    pub fn control_recovery_online(
        &mut self, revision:u64, request:&n::Record, envelope:&n::Record,
        publication:&Publication, lease:Option<&n::Record>, peer:&AuthenticatedPeer,
        host_key:&SigningKey, time:az::Time,
    ) -> Result<Value> {
        self.control_recovery_online_with_resolution(revision, request, envelope, publication, lease, peer, host_key, time, None)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn control_recovery_online_with_resolution(
        &mut self, revision:u64, request:&n::Record, envelope:&n::Record,
        publication:&Publication, lease:Option<&n::Record>, peer:&AuthenticatedPeer,
        host_key:&SigningKey, time:az::Time,
        resolution: Option<(&climax_host_channel::continuity::Query, &Signed)>,
    ) -> Result<Value> {
        self.control_recovery_observed(revision,request,envelope,publication,lease,peer,
            host_key,time,resolution,|_| Ok(()))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn control_recovery_observed(
        &mut self, revision:u64, request:&n::Record, envelope:&n::Record,
        publication:&Publication, lease:Option<&n::Record>, peer:&AuthenticatedPeer,
        host_key:&SigningKey, time:az::Time,
        resolution: Option<(&climax_host_channel::continuity::Query, &Signed)>,
        before_commit: impl FnOnce(&ResolvedPlan) -> Result<()>,
    ) -> Result<Value> {
        require(request.definition()=="ingress-control", "schema_invalid")?;
        let q=request.value();
        require(["status","collect","cancel"].contains(&d::text(&q["action"])),"recovery_action_denied")?;
        let original=self.store().snapshot()?;
        require(original.revision()==revision,"invalid_transition")?;
        let plan=match original.operation(&q["owner"]) {
            Ok(operation)=>Some(operation.plan().clone()),
            Err(error)=>{
                original.diagnostic(&q["owner"]).ok_or(error)?;
                None
            }
        };
        let mut preview=Broker::new(crate::store::MemoryStore::preview(original)?);
        // Reuse the complete signed, channel-bound selection/lease verifier.
        // Its acknowledgement is deliberately discarded, never transmitted as
        // proof that this preview policy was durably applied by the host.
        preview.continuity_floor = self.continuity_floor;
        preview.apply_native_policy_with_resolution(revision,publication,lease,peer,host_key,time,resolution)?;
        let indexed_preview=preview.store().snapshot()?.native_policy().is_some_and(|p|p["session_continuity_version"]==3);
        if !indexed_preview {
            self.continuity_floor = self.continuity_floor.max(preview.continuity_floor);
        }
        let authorized=preview.control_online(preview.store().snapshot()?.revision(),request,envelope,time)?;
        let Some(plan)=plan else {
            self.continuity_floor=self.continuity_floor.max(preview.continuity_floor);
            return Ok(authorized);
        };
        let after=preview.store().snapshot()?;
        require(after.operation(&q["owner"])?.plan()==&plan,"binding_mismatch")?;
        let fresh=after.native_policy().ok_or("not_initialized")?;
        let result_key=raw_digest(&climax_contracts::canonical::canonical(&json!({"actor":q["actor"],"request_id":q["request_id"]}))?);
        let evidence_key=envelope.value()["payload_hex"].as_str().map(unhex).transpose()?;
        let evidence_id=if envelope.value()["kind"]=="online-authorization" {
            let evidence=climax_contracts::canonical::parse(evidence_key.as_deref().ok_or("authentication")?)?;
            Some(d::text(&evidence["id"]).to_owned())
        } else {None};
        let result = self.store_mut().transaction(revision,|state| {
            require(state.operation(&q["owner"])?.plan()==&plan,"binding_mismatch")?;
            if after.operation(&q["owner"])?.cancel_requested() {
                // A revocation learned while checking this exact operation has
                // the existing cancel-on-revoke meaning; it is never settlement.
                let operation=state.operation_mut(&q["owner"])?;
                if !operation.terminal(){operation.cancel_requested=true;operation.retry_actor=None;}
            }
            let policy=state.native_policy.as_mut().ok_or("not_initialized")?;
            if q["action"]=="cancel" || n::home_release(q) {
                if let Some(key)=&evidence_id {
                    require(fresh["evidence_owners"][key]==q["owner"],"binding_mismatch")?;
                    policy["evidence_owners"][key]=fresh["evidence_owners"][key].clone();
                }
                if q["action"]=="cancel" {
                    policy["results"][&result_key]=fresh["results"][&result_key].clone();
                }
            }
            require(uint(&fresh["last_now_ms"])? >= uint(&policy["last_now_ms"])?,"untrusted_time")?;
            policy["last_now_ms"]=fresh["last_now_ms"].clone();
            crate::output_collection::confirm_delivery(state,q)?;
            // The signed preview and the real writer agree on the original,
            // policy, evidence owner and request. This is NOT a commit receipt.
            if q["action"]=="cancel" && !state.operation(&q["owner"])?.terminal()
                && authorized["cancel_requested"]==true && authorized["termination_proven"]==false
                && authorized["owner"]==q["owner"] && authorized["request_id"]==q["request_id"] {
                before_commit(&plan)?;
            }
            Ok(authorized)
        })?;
        self.continuity_floor = self.continuity_floor.max(preview.continuity_floor);
        Ok(result)
    }

    pub fn control_online(
        &mut self,
        revision: u64,
        request: &n::Record,
        envelope: &n::Record,
        time: az::Time,
    ) -> Result<Value> {
        require(request.definition() == "ingress-control", "schema_invalid")?;
        let offline=envelope.value()["kind"]=="identity-attestation";
        let fresh=self.current_execution_view(time)?;
        let snapshot=self.store().snapshot()?;
        require(snapshot.revision()==revision,"invalid_transition")?;
        let q=request.value();
        if let Some(result) = snapshot.control_diagnostic(q) {
            let e=if offline{crate::offline::control_context(&fresh,envelope,request,time)?}
                else{let e=evidence(&fresh,envelope,time)?;n::bind_control(&e,request)?;e.value().clone()};
            require(e["target"]==result["target"],"binding_mismatch")?;
            let history=az::History{owner:&result["owner"],initiator:&result["initiator"],
                target:&result["target"],workspace:(!result["workspace"].is_null()).then_some(&result["workspace"])};
            az::Policy::new(fresh["selected"]["policy"].clone())?.authorize(az::Input{
                actor:&e["actor"],action:d::text(&e["action"]),resource:&e["resource"],
                history:Some(&history),execution:None,time})?;
            if let Some(op) = snapshot.operations().get(d::text(&q["owner"]["operation_id"])) {
                // A committed handoff must still name the same immutable
                // operation, receipt and streams. Never cover an active proof.
                let pages = result["output"].as_array().ok_or("retention_output")?;
                require(!snapshot.home_pending(op)
                    && crate::execution_diagnostic::project(op, pages.clone())? == *result,
                    "retention_binding")?;
            }
            return crate::execution_diagnostic::response(result,q);
        }
        self.store_mut().transaction(revision,|s|{
            let p=&fresh;let e=if offline{crate::offline::control_context(p,envelope,request,time)?}
                else{let e=evidence(p,envelope,time)?;n::bind_control(&e,request)?;e.value().clone()};
            let q=request.value();let op=s.operation(&q["owner"])?;let v=op.plan().value();let i=&v["identity"];
            let workspace=workspace_resource(i);let target=json!({"host_ref":i["host_ref"],"host_generation":i["host_generation"],"broker_ref":i["broker"]["ref"],"broker_generation":i["broker"]["generation"]});
            require(e["target"]==target,"binding_mismatch")?;
            let history=az::History{owner:&v["owner"],initiator:&i["principal"],target:&target,workspace:workspace.as_ref()};
            az::Policy::new(p["selected"]["policy"].clone())?.authorize(az::Input{actor:&e["actor"],action:d::text(&e["action"]),resource:&e["resource"],history:Some(&history),execution:None,time})?;
            let result_key=raw_digest(&climax_contracts::canonical::canonical(&json!({"actor":q["actor"],"request_id":q["request_id"]}))?);
            let request_digest=n::digest_v2("request",q)?;
            if n::home_release(q) {
                require(!offline,"authentication")?;
                verify_home_release(op,&e,q)?;
            } else {
                require(!e["id"].as_str().is_some_and(|id|id.starts_with(n::HOME_RELEASE)),"binding_mismatch")?;
            }
            if q["action"]=="cancel" && let Some(old)=p["results"].get(&result_key) {
                    require(old["request_digest"]==request_digest,"retry_conflict")?;
                    let result=old["result"].clone();
                    // Current permission and exact request/owner were checked
                    // above. Renewed signed authentication still needs replay
                    // bookkeeping even when cancellation returns its old result.
                    let p=s.native_policy.as_mut().unwrap();
                    let key=e["id"].as_str().unwrap_or("");let owner=q["owner"].clone();
                    if !offline {require(p["evidence_owners"].get(key).is_none_or(|o|*o==owner),"replay")?;p["evidence_owners"][key]=owner;}
                    p["last_now_ms"]=json!(time.now_ms);
                    return Ok(result);
            }
            let response=match d::text(&q["action"]) {
                "status"=>json!({"owner":v["owner"],"initiator":i["principal"],"outcome":op.outcome(),"terminal":op.terminal(),"cancel_requested":op.cancel_requested()}),
                "collect"=>json!({"owner":v["owner"],"initiator":i["principal"],"plan":v,"settlement":op.settlement().map(|r|r.value()),"receipt":op.attempts().last().and_then(|a|a.receipt()).map(|r|r.value()),"cursor":q["cursor"]}),
                "cancel"=>{
                    let op=s.operation_mut(&q["owner"])?;
                    if !op.terminal(){op.cancel_requested=true;op.retry_actor=None;}
                    json!({"owner":q["owner"],"request_id":q["request_id"],"actor":e["actor"]["subject"],"cancel_requested":op.cancel_requested(),"termination_proven":false})
                }
                _=>return Err("unsupported_version")
            };
            let p=s.native_policy.as_mut().unwrap();
            p["last_now_ms"]=json!(time.now_ms);
            if n::home_release(q) {
                let key=d::text(&e["id"]);
                require(p["evidence_owners"].get(key).is_none_or(|o|*o==q["owner"]),"replay")?;
                p["evidence_owners"][key]=q["owner"].clone();
            }
            if q["action"]=="cancel" {
                // Signed read evidence is already bound to its exact owner
                // and action. Observing it creates no replay reservation.
                let key=e["id"].as_str().unwrap_or("");
                let owner=q["owner"].clone();
                if !offline {
                    require(p["evidence_owners"].get(key).is_none_or(|o|*o==owner),"replay")?;
                    p["evidence_owners"][key]=owner;
                }
                p["results"][result_key]=json!({"actor":q["actor"],"request_digest":request_digest,"result":response});
            }
            crate::output_collection::confirm_delivery(s,q)?;
            Ok(response)
        })
    }
    pub fn host_action_online(
        &mut self,
        revision: u64,
        request: &climax_host_channel::online::ActionRequest,
        signed: &Signed,
        profiles: Option<Value>,
        time: az::Time,
    ) -> Result<Value> {
        request.validate()?;
        self.store_mut().transaction(revision, |s| {
            let p = s.native_policy.as_mut().ok_or("not_initialized")?;
            let a = host_action_authorization(p, request, signed, time)?;
            if request.action == "inventory.read" {
                require(profiles.is_none(), "binding_mismatch")?;
                return Ok(json!({"target":request.target,"profiles":p["profiles"],"policy":a.policy,"host_revision":p["revision"],"mode":"online"}));
            }
            let key = host_result_key(&a.actor["subject"], &request.request_id)?;
            let change = request.change.as_ref().ok_or("schema_invalid")?;
            let profiles = profiles.ok_or("schema_invalid")?;
            require(raw_digest(&climax_contracts::canonical::canonical(&profiles)?) == change.successor_digest, "binding_mismatch")?;
            if let Some(old) = p["results"].get(&key) {
                require(old["request_digest"] == a.request_digest, "retry_conflict")?;
                return Ok(host_result_response(&old["result"]));
            }
            require(uint(&p["revision"])? == change.expected_revision, "revision_conflict")?;
            crate::host_admin::narrower(&profiles, &p["maximum"])?;
            let d = &p["delegation"];
            if d.is_null() {
                // Retain the exact signed request and successor in the existing
                // protected result history without advancing the policy epoch.
                let result = json!({"status":"pending_local_approval","request_id":request.request_id,
                    "actor":a.actor["subject"],"host_revision":p["revision"],"successor_digest":change.successor_digest,
                    "proposal":{"schema":"climax.host-policy-proposal/1","signed":signed,"profiles":profiles},"local_approval":null});
                p["results"][key] = json!({"actor":a.actor["subject"],"request_digest":a.request_digest,"result":result});
                p["last_now_ms"] = json!(time.now_ms);
                return Ok(host_result_response(&result));
            }
            require(d["active"] == true && uint(&d["generation"])? == change.delegation_generation
                && d["authority_id"] == a.policy["authority_id"] && d["authority_generation"] == a.policy["authority_generation"]
                && d["operations"].as_array().is_some_and(|v| v.contains(&json!("profiles"))), "delegation_denied")?;
            crate::host_admin::narrower(&profiles, &d["maximum"])?;
            p["profiles"] = profiles;
            p["last_now_ms"] = json!(time.now_ms);
            crate::host_admin::bump(p)?;
            let result = json!({"status":"applied","request_id":request.request_id,"actor":a.actor["subject"],"host_revision":p["revision"],"successor_digest":change.successor_digest});
            p["results"][key] = json!({"actor":a.actor["subject"],"request_digest":a.request_digest,"result":result});
            Ok(result)
        })
    }

    /// Approve only the retained, signed successor named by this actor/request.
    /// Protected local peer authentication and current installation authorization
    /// are both required at the serialized commit. No standing delegation is made.
    #[allow(clippy::too_many_arguments)]
    pub fn approve_host_action_online(
        &mut self,
        revision: u64,
        peer: &crate::host_admin::LocalAdminPeer,
        admin_generation: u64,
        actor: &Value,
        request: &climax_host_channel::online::ActionRequest,
        time: az::Time,
    ) -> Result<Value> {
        request.validate()?;
        require(request.action == "host.policy.manage", "permission_denied")?;
        self.store_mut().transaction(revision, |s| {
            let p = s.native_policy.as_mut().ok_or("not_initialized")?;
            crate::host_admin::local(p, peer, admin_generation)?;
            let key = host_result_key(actor, &request.request_id)?;
            let old = p["results"].get(&key).ok_or("proposal_missing")?.clone();
            let digest = climax_host_channel::hash(&climax_host_channel::encode(request)?);
            require(
                old["actor"] == *actor && old["request_digest"] == digest,
                "binding_mismatch",
            )?;
            require(!old["result"]["proposal"].is_null(), "proposal_missing")?;
            if old["result"]["status"] == "applied" {
                // Reconcile only: expired remote evidence does not rerun a commit.
                return Ok(host_result_response(&old["result"]));
            }
            require(
                old["result"]["status"] == "pending_local_approval",
                "invalid_transition",
            )?;
            let signed: Signed =
                serde_json::from_value(old["result"]["proposal"]["signed"].clone())
                    .map_err(|_| "schema_invalid")?;
            let a = host_action_authorization(p, request, &signed, time)?;
            require(a.actor["subject"] == *actor, "binding_mismatch")?;
            let change = request.change.as_ref().ok_or("schema_invalid")?;
            require(
                uint(&p["revision"])? == change.expected_revision,
                "revision_conflict",
            )?;
            let profiles = old["result"]["proposal"]["profiles"].clone();
            require(
                raw_digest(&climax_contracts::canonical::canonical(&profiles)?)
                    == change.successor_digest,
                "binding_mismatch",
            )?;
            crate::host_admin::narrower(&profiles, &p["maximum"])?;
            p["profiles"] = profiles;
            p["last_now_ms"] = json!(time.now_ms);
            crate::host_admin::bump(p)?;
            let mut result = old["result"].clone();
            result["status"] = json!("applied");
            result["host_revision"] = p["revision"].clone();
            result["local_approval"] =
                json!({"uid":p["admin"]["uid"],"generation":p["admin"]["generation"]});
            p["results"][key]["result"] = result.clone();
            Ok(host_result_response(&result))
        })
    }
}
pub(crate) fn host_result_key(actor: &Value, request_id: &str) -> Result<String> {
    Ok(raw_digest(&climax_contracts::canonical::canonical(
        &json!({"actor":actor,"request_id":request_id}),
    )?))
}
fn host_result_response(result: &Value) -> Value {
    let mut response = result.clone();
    if let Some(o) = response.as_object_mut() {
        o.remove("proposal");
    }
    response
}
pub(crate) fn host_action_authorization(
    p: &Value,
    request: &climax_host_channel::online::ActionRequest,
    signed: &Signed,
    time: az::Time,
) -> Result<climax_host_channel::online::ActionAuthorization> {
    use climax_host_channel::online::{ACTION_DOMAIN, ActionAuthorization};
    let selected = policy(p)?;
    let a: ActionAuthorization = signed.verify(ACTION_DOMAIN, &trust_key(p)?)?;
    a.validate()?;
    require(
        a.request == *request
            && a.key_ref == p["trust"]["key_ref"]
            && a.policy == *selected.identity()
            && request.target == p["trust"]["target"],
        "binding_mismatch",
    )?;
    time.contains(a.not_before_ms, a.expires_ms)?;
    require(time.now_ms >= uint(&p["last_now_ms"])?, "untrusted_time")?;
    selected.authorize(az::Input {
        actor: &a.actor,
        action: &request.action,
        resource: &request.resource,
        history: None,
        execution: None,
        time,
    })?;
    Ok(a)
}

// Historical results without a proposal retain their exact immutable encoding.
// A proposal is private broker history, never an alternate authorization token.
pub(crate) fn validate_host_proposal(id: &str, record: &Value) -> Result<()> {
    let r = &record["result"];
    let Some(proposal) = r.get("proposal") else {
        return Ok(());
    };
    require(
        proposal.as_object().is_some_and(|v| v.len() == 3)
            && proposal["schema"] == "climax.host-policy-proposal/1",
        "schema_invalid",
    )?;
    let signed: Signed =
        serde_json::from_value(proposal["signed"].clone()).map_err(|_| "schema_invalid")?;
    let a: climax_host_channel::online::ActionAuthorization =
        climax_host_channel::decode(&signed.payload)?;
    a.validate()?;
    let c = a.request.change.as_ref().ok_or("schema_invalid")?;
    require(
        a.request.action == "host.policy.manage"
            && signed.signature.len() == 64
            && record["actor"] == a.actor["subject"]
            && record["request_digest"] == a.request_digest
            && id == host_result_key(&a.actor["subject"], &a.request.request_id)?
            && r.as_object().is_some_and(|v| v.len() == 7)
            && r["request_id"] == a.request.request_id
            && r["actor"] == a.actor["subject"]
            && r["successor_digest"] == c.successor_digest
            && raw_digest(&climax_contracts::canonical::canonical(
                &proposal["profiles"],
            )?) == c.successor_digest,
        "binding_mismatch",
    )?;
    crate::host_admin::narrower(&proposal["profiles"], &proposal["profiles"])?;
    if r["status"] == "pending_local_approval" {
        require(
            r["local_approval"].is_null() && uint(&r["host_revision"])? == c.expected_revision,
            "invalid_transition",
        )?;
    } else {
        require(
            r["status"] == "applied"
                && uint(&r["host_revision"])?
                    == c.expected_revision
                        .checked_add(1)
                        .ok_or("counter_exhausted")?
                && r["local_approval"]
                    .as_object()
                    .is_some_and(|v| v.len() == 2)
                && uint(&r["local_approval"]["uid"])? <= u32::MAX as u64
                && uint(&r["local_approval"]["generation"])? > 0,
            "invalid_transition",
        )?;
    }
    Ok(())
}
pub(crate) fn host_result_successor(
    old: &Value,
    next: &Value,
    before: &Value,
    after: &Value,
) -> Result<()> {
    if old == next {
        return Ok(());
    }
    require(
        old["result"]["status"] == "pending_local_approval" && !old["result"]["proposal"].is_null(),
        "replay",
    )?;
    require(
        before["revision"] == old["result"]["host_revision"]
            && uint(&after["revision"])? == uint(&before["revision"])? + 1
            && after["profiles"] == old["result"]["proposal"]["profiles"]
            && before["admin"] == after["admin"]
            && before["admin"]["active"] == true,
        "invalid_transition",
    )?;
    let mut expected = old.clone();
    expected["result"]["status"] = json!("applied");
    expected["result"]["host_revision"] = after["revision"].clone();
    expected["result"]["local_approval"] =
        json!({"uid":before["admin"]["uid"],"generation":before["admin"]["generation"]});
    require(*next == expected, "replay")
}

pub(crate) fn workspace_resource(i: &Value) -> Option<Value> {
    if i["workspace"].is_null() {
        None
    } else {
        Some(
            json!({"kind":"workspace","host_ref":i["host_ref"],"host_generation":i["host_generation"],"workspace_ref":i["workspace"]["ref"],"workspace_generation":i["workspace"]["generation"]}),
        )
    }
}

pub(crate) struct HostResources<'a, H: crate::plan::HostAuthority>(pub &'a H);
impl<H: crate::plan::HostAuthority> Resources for HostResources<'_, H> {
    fn resolve(&self, _: &n::Record) -> Result<Resolution> {
        Err("unsupported_version")
    }
    fn current(&self, p: &ResolvedPlan, l: &Value, s: CheckStage) -> Result<CurrentFacts> {
        self.0.current(p, l, s)
    }
    fn authorize_retry(&self, p: &ResolvedPlan, a: &str) -> Result<()> {
        self.0.authorize_retry_actor(p, a)
    }
}

/// Trusted physical endpoint adapter. It must authenticate the original writer
/// and send a cancellation request; returned transport success is not termination.
pub trait CancellationDispatcher {
    fn cancel(&mut self, operation: &Operation) -> Result<Value>;
}
impl<S: DomainStore> Broker<S> {
    /// Retained flags are the existing operation state, not another queue. A
    /// reconnect repeats exact cancellation until physical evidence settles it.
    pub fn dispatch_online_cancellations(
        &self,
        dispatcher: &mut impl CancellationDispatcher,
    ) -> Result<Vec<Value>> {
        let state = self.store().snapshot()?;
        Ok(state.operations().values().filter(|o|o.plan().value()["schema"]=="climax.plan/2" && o.cancel_requested() && !o.terminal())
            .map(|op|match dispatcher.cancel(op){
                Ok(result)=>json!({"owner":op.plan().value()["owner"],"dispatch":"delivered","result":result}),
                Err(error)=>json!({"owner":op.plan().value()["owner"],"dispatch":"pending","error":error})
            }).collect())
    }
}
