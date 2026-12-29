//! Bounded-offline selection in the original broker domain; volatile boot gate.
use crate::{broker::Broker, decisions::require, store::DomainStore};
use climax_contracts::{
    Result, authorization as az,
    canonical::{raw_digest, unhex},
    native as n,
};
use climax_host_channel::{offline as ev, transport::AuthenticatedPeer};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
pub type Runtime = Arc<Mutex<Option<(ev::TimeAnchor, n::Record)>>>;
pub fn boot_ms() -> Result<u64> {
    #[cfg(target_os = "linux")]
    {
        let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
        Ok((t.tv_sec as u64)
            .checked_mul(1000)
            .ok_or("untrusted_time")?
            + (t.tv_nsec as u64) / 1_000_000)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err("unsupported_offline_clock")
    }
}
/// Sample the host clocks together. Evaluator clocks remain explicit for
/// deterministic qualification; the volatile continuity anchor must not include
/// signature/store processing latency between its wall and boot samples.
pub(crate) fn sample_clock(skew_ms: u64) -> Result<(az::Time, u64)> {
    let before = boot_ms()?;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "untrusted_time")?
        .as_millis()
        .try_into()
        .map_err(|_| "untrusted_time")?;
    let after = boot_ms()?;
    require(after >= before && after - before <= 1, "untrusted_time")?;
    Ok((az::Time { now_ms, skew_ms }, before + (after - before) / 2))
}
pub(crate) fn validate_retained(p: &Value) -> Result<()> {
    let o = &p["offline"];
    require(
        o.as_object().is_some_and(|m| {
            m.len() == 3
                && ["maximum_window_ms", "lease", "issuances"]
                    .iter()
                    .all(|k| m.contains_key(*k))
        }),
        "schema_invalid",
    )?;
    require(
        o["maximum_window_ms"]
            .as_u64()
            .is_some_and(|v| v == 0 || (1000..=86_400_000).contains(&v)),
        "unsupported_window",
    )?;
    for (id, digest) in o["issuances"].as_object().ok_or("schema_invalid")? {
        climax_contracts::schema::validate(&json!(id), "id")?;
        climax_contracts::schema::validate(digest, "digest")?;
    }
    if !o["lease"].is_null() {
        let e = n::Record::from_value(o["lease"].clone(), "signed-evidence")?;
        require(e.value()["kind"] == "policy-lease", "binding_mismatch")?;
        let l = n::Record::decode(
            &unhex(e.value()["payload_hex"].as_str().ok_or("schema_invalid")?)?,
            "policy-lease",
            true,
        )?;
        require(
            o["issuances"][l.value()["id"].as_str().ok_or("schema_invalid")?]
                == raw_digest(e.original_bytes()),
            "publication_conflict",
        )?;
    }
    Ok(())
}
/// A protected physical reader invokes this on every read; no saved plan or
/// persisted policy can construct its post-restart renewal proof.
pub fn execution_view(mut p: Value, runtime: &Runtime, time: az::Time) -> Result<Value> {
    if p["selected"]["update"]["mode"] == "bounded_offline" {
        let mut gate = runtime.lock().map_err(|_| "unready")?;
        let (anchor, envelope) = gate.as_mut().ok_or("online_renewal_required")?;
        let (wall, boot) = sample_clock(time.skew_ms)?;
        anchor.check(wall, boot)?;
        let digest=raw_digest(envelope.original_bytes());
        let lease = ev::lease(&p, envelope, time)?;
        p["offline"]["lease"]=envelope.value().clone();
        require(
            lease.value()["offline_window_ms"]
                .as_u64()
                .ok_or("schema_invalid")?
                <= p["offline"]["maximum_window_ms"]
                    .as_u64()
                    .ok_or("schema_invalid")?,
            "host_ceiling",
        )?;
        p["offline_runtime_digest"] = json!(digest);
    }
    Ok(p)
}
pub(crate) fn fresh_lease(p: &Value, time: az::Time) -> Result<n::Record> {
    let e = n::Record::from_value(p["offline"]["lease"].clone(), "signed-evidence")?;
    require(
        p["offline_runtime_digest"] == raw_digest(e.original_bytes()),
        "online_renewal_required",
    )?;
    ev::lease(p, &e, time)
}
impl<S: DomainStore> Broker<S> {
    /// Current process's signed read-model bytes, not an admission decision.
    pub fn offline_lease(&self)->Result<Option<n::Record>>{
        Ok(self.offline_runtime.lock().map_err(|_|"unready")?.as_ref().map(|(_,e)|e.clone()))
    }
    pub fn select_offline_lease(
        &mut self,
        revision: u64,
        envelope: &n::Record,
        peer: &AuthenticatedPeer,
        time: az::Time,
    ) -> Result<()> {
        let (wall, boot) = sample_clock(time.skew_ms)?;
        let state=self.store().snapshot()?;
        require(state.revision()==revision,"invalid_transition")?;
        let p=state.native_policy().ok_or("not_initialized")?;
        require(p["trust"]["channel_fingerprint"]==peer.fingerprint(),"authentication")?;
        validate_renewal(p,envelope,time)?;
        {
            let gate=self.offline_runtime.lock().map_err(|_|"unready")?;
            if let Some((_,prior))=gate.as_ref() {
                let old=climax_host_channel::verify_native(prior,"policy-lease",p["trust"]["key_ref"].as_str().ok_or("authentication")?,&unhex(p["trust"]["public_key_hex"].as_str().ok_or("authentication")?)?)?;
                let next=ev::lease(p,envelope,time)?;
                if old.value()["policy"]==next.value()["policy"] {
                    require(next.value()["validity"]["issued_ms"].as_u64()>=old.value()["validity"]["issued_ms"].as_u64(),"stale_policy")?;
                }
            }
        }
        // Persist exact bytes before acknowledgement; only the current process
        // can attach a fresh online time anchor. Disk bytes never reopen admission.
        self.store_mut().retain_offline_lease(revision,envelope)?;
        *self.offline_runtime.lock().map_err(|_|"unready")? =
            Some((ev::TimeAnchor::renewed(wall, boot), envelope.clone()));
        Ok(())
    }
    pub(crate) fn current_execution_view(&self, time: az::Time) -> Result<Value> {
        execution_view(
            self.store()
                .snapshot()?
                .native_policy()
                .ok_or("not_initialized")?
                .clone(),
            &self.offline_runtime,
            time,
        )
    }
}

pub(crate) fn authenticate_submission(
    p: &Value,
    envelope: &n::Record,
    proof: &n::Record,
    time: az::Time,
) -> Result<Value> {
    let selected = fresh_lease(p, time)?;
    let lease = ev::lease(p, envelope, time)?;
    require(selected == lease, "stale_policy")?;
    let actor = ev::caller(p, proof, time)?;
    Ok(
        json!({"id":lease.value()["id"],"policy":lease.value()["policy"],"target":lease.value()["target"],"actor":actor,
        "validity":lease.value()["validity"],"maximum_lifetime_ms":lease.value()["offline_window_ms"]}),
    )
}
pub(crate) fn authorize_submission(
    p: &Value,
    e: &mut Value,
    request: &n::Record,
    time: az::Time,
) -> Result<()> {
    let q = request.value();
    let i = &q["target_identity"];
    let target = json!({"host_ref":i["host_ref"],"host_generation":i["host_generation"],"broker_ref":i["broker"]["ref"],"broker_generation":i["broker"]["generation"]});
    require(target == e["target"], "binding_mismatch")?;
    let resource = if i["workspace"].is_null() {
        json!({"kind":"host","host_ref":i["host_ref"],"host_generation":i["host_generation"],"include_descendants":false})
    } else {
        json!({"kind":"workspace","host_ref":i["host_ref"],"host_generation":i["host_generation"],"workspace_ref":i["workspace"]["ref"],"workspace_generation":i["workspace"]["generation"]})
    };
    let policy = az::Policy::new(p["selected"]["policy"].clone())?;
    let decision = policy.authorize(az::Input {
        actor: &e["actor"],
        action: "execution.submit",
        resource: &resource,
        history: None,
        execution: Some(az::Execution {
            target: &target,
            bounds: &q["bounds"],
        }),
        time,
    })?;
    let entitlement = decision.entitlement.ok_or("entitlement_required")?;
    require(entitlement["approval"] == "standing", "approval_required")?;
    e["entitlement"] = entitlement;
    e["action"] = json!("execution.submit");
    e["approval"] = json!("standing");
    e["resource"] = resource;
    e["binding"] = json!({"kind":"request","request_contract":"climax.public-request/2","request_digest":n::digest_v2("request",q)?});
    Ok(())
}
pub(crate) fn verify_plan(
    p: &Value,
    plan: &crate::plan::ResolvedPlan,
    time: az::Time,
) -> Result<()> {
    fresh_lease(p, time)?;
    let actor = ev::caller(p, plan.offline_caller().ok_or("authentication")?, time)?;
    require(
        actor == plan.value()["authority"]["actor"],
        "authentication",
    )?;
    let envelope = plan.online_evidence().ok_or("authentication")?;
    let lease = ev::lease(p, envelope, time)?;
    let derivation = plan.lease_derivation()?.ok_or("binding_mismatch")?;
    let a = &plan.value()["authority"];
    let policy = az::Policy::new(p["selected"]["policy"].clone())?;
    require(
        a["policy"] == lease.value()["policy"]
            && a["evidence_id"] == lease.value()["id"]
            && plan.value()["identity"]["policy_epoch"]
                == p["revision"].as_u64().ok_or("schema_invalid")?.to_string(),
        "stale_policy",
    )?;
    let decision = policy.authorize(az::Input {
        actor: &actor,
        action: "execution.submit",
        resource: &a["entitlement"]["resource"],
        history: None,
        execution: Some(az::Execution {
            target: &lease.value()["target"],
            bounds: &plan.value()["bounds"],
        }),
        time,
    })?;
    require(
        decision.entitlement.as_ref() == Some(&a["entitlement"])
            && derivation.value()["binding"]["request_digest"]
                == plan.value()["request_fingerprint"],
        "authority_denied",
    )?;
    let profile = crate::online::profile(p, &plan.value()["identity"])?;
    for (snapshot, field) in [
        ("local_ceiling", "ceiling"),
        ("workspace_ceiling", "workspace_ceiling"),
        ("run_as_ceiling", "run_as_ceiling"),
    ] {
        require(a[snapshot] == profile[field], "host_ceiling")?;
    }
    crate::online::check_plan(
        plan.value(),
        &plan.value()["identity"],
        time.now_ms.try_into().map_err(|_| "untrusted_time")?,
        true,
        false,
    )?;
    Ok(())
}
impl<S: DomainStore> Broker<S> {
    #[allow(clippy::too_many_arguments)]
    pub fn admit_offline(
        &mut self,
        revision: u64,
        retry: &n::Record,
        original: &[u8],
        proof: &n::Record,
        resources: &impl crate::online::Resources,
        time: az::Time,
    ) -> Result<crate::broker::Admission> {
        let p = self.current_execution_view(time)?;
        fresh_lease(&p, time)?;
        let lease = n::Record::from_value(p["offline"]["lease"].clone(), "signed-evidence")?;
        self.admit_online_inner(
            revision,
            retry,
            original,
            &lease,
            None,
            Some(proof),
            resources,
            time,
        )
    }
}

pub(crate) fn validate_renewal(p: &Value, envelope: &n::Record, time: az::Time) -> Result<()> {
    require(p["schema"] == "climax.host-policy/2", "host_ceiling")?;
    let lease = ev::lease(p, envelope, time)?;
    let l = lease.value();
    require(
        l["offline_window_ms"].as_u64().ok_or("schema_invalid")?
            <= p["offline"]["maximum_window_ms"]
                .as_u64()
                .ok_or("schema_invalid")?
            && time.now_ms >= p["last_now_ms"].as_u64().ok_or("untrusted_time")?,
        "host_ceiling",
    )?;
    let id = l["id"].as_str().ok_or("schema_invalid")?;
    let digest = raw_digest(envelope.original_bytes());
    require(
        p["offline"]["issuances"]
            .get(id)
            .is_none_or(|d| *d == digest),
        "publication_conflict",
    )?;
    require(p["offline"]["issuances"].get(id).is_some() || id==ev::issuance_id(l)?, "publication_conflict")?;
    // Legacy issuance tombstones remain unchanged in protected history. New
    // content-addressed IDs need no growing tombstone set.

    Ok(())
}

impl<S: DomainStore> Broker<S> {
    pub fn offline_actor(&self, proof: &n::Record, time: az::Time) -> Result<Value> {
        let p = self.current_execution_view(time)?;
        fresh_lease(&p, time)?;
        ev::caller(&p, proof, time)
    }
    pub fn offline_capabilities(
        &self,
        proof: &n::Record,
        resource: &Value,
        time: az::Time,
    ) -> Result<Value> {
        let state = self.store().snapshot()?;
        let p = state.native_policy().ok_or("not_initialized")?;
        n::validate(resource, "resource")?;
        require(
            ["host", "workspace"].iter().any(|k| resource["kind"] == *k)
                && resource["host_ref"] == p["trust"]["target"]["host_ref"]
                && resource["host_generation"] == p["trust"]["target"]["host_generation"],
            "binding_mismatch",
        )?;
        let actor = match ev::caller(p, proof, time) {
            Ok(actor) => actor,
            Err(error) if ["authentication", "expired", "not_admitted", "permission_denied", "stale_policy", "untrusted_time"].contains(&error) => {
                // Readiness only: disclose neither policy/grants nor caller claims
                // when the independently presented caller evidence is invalid.
                return Ok(json!({"read":false,"execute":false,"control":"requires_operation",
                    "revision":null,"reason":"caller_evidence_invalid","selected_mode":p["selected"]["update"]["mode"],
                    "route_reachable":true,"caller_evidence_valid":false,"caller_expires_ms":null,
                    "lease_valid":null,"lease_expires_ms":null,"host_application_state":"unknown",
                    "entitlement_within_host_ceiling":null,"restart_renewal_required":null}));
            }
            Err(error) => return Err(error),
        };
        let ready = self
            .current_execution_view(time)
            .and_then(|v| fresh_lease(&v, time));
        let reason = ready.as_ref().err().copied();
        let policy = az::Policy::new(p["selected"]["policy"].clone())?;
        let read=policy.authorize(az::Input{actor:&actor,action:"inventory.read",resource:&json!({"kind":"host","host_ref":resource["host_ref"],"host_generation":resource["host_generation"],"include_descendants":false}),history:None,execution:None,time}).is_ok();
        let execute = policy.value()["entitlements"]
            .as_object()
            .ok_or("schema_invalid")?
            .values()
            .any(|row| {
                let bounds = &row["contract"]["bounds"];
                policy
                    .authorize(az::Input {
                        actor: &actor,
                        action: "execution.submit",
                        resource,
                        history: None,
                        execution: Some(az::Execution {
                            target: &p["trust"]["target"],
                            bounds,
                        }),
                        time,
                    })
                    .is_ok()
                    && p["profiles"].as_array().is_some_and(|rs| {
                        rs.iter().any(|r| {
                            (if resource["kind"] == "workspace" {
                                r["identity"]["workspace"]["ref"] == resource["workspace_ref"]
                                    && r["identity"]["workspace"]["generation"]
                                        == resource["workspace_generation"]
                            } else {
                                r["identity"]["workspace"].is_null()
                            }) && ["ceiling", "workspace_ceiling", "run_as_ceiling"]
                                .iter()
                                .all(|k| az::within(bounds, &r[*k]).is_ok())
                        })
                    })
            });
        let live=self.offline_runtime.lock().map_err(|_|"unready")?;
        let retained=live.as_ref().map(|(_,e)|e.value()).unwrap_or(&p["offline"]["lease"]);
        let lease = retained
            .as_object()
            .and_then(|e| e.get("payload_hex"))
            .and_then(Value::as_str)
            .and_then(|h| unhex(h).ok())
            .and_then(|b| n::Record::decode(&b, "policy-lease", true).ok());
        Ok(
            json!({"read":read&&ready.is_ok(),"execute":execute&&ready.is_ok(),"control":"requires_operation",
            "revision":p["selected"]["update"]["control_revision"],"reason":reason.unwrap_or(if execute{"requires_current_host_admission"}else{"no_current_execution_entitlement"}),
            "selected_mode":p["selected"]["update"]["mode"],"route_reachable":true,"caller_evidence_valid":true,
            "caller_expires_ms":actor["credential_expires_ms"],"lease_valid":ready.is_ok(),"lease_expires_ms":lease.as_ref().map(|l|l.value()["validity"]["expires_ms"].clone()),
            "host_application_state":if ready.is_ok(){"applied"}else{"admission_closed"},"entitlement_within_host_ceiling":execute,
            "restart_renewal_required":live.is_none()}),
        )
    }
    pub fn inventory_offline(
        &self,
        proof: &n::Record,
        request: &climax_host_channel::online::ActionRequest,
        time: az::Time,
    ) -> Result<Value> {
        request.validate()?;
        require(request.action == "inventory.read", "permission_denied")?;
        let p = self.current_execution_view(time)?;
        fresh_lease(&p, time)?;
        require(request.target == p["trust"]["target"], "binding_mismatch")?;
        let actor = ev::caller(&p, proof, time)?;
        let policy = az::Policy::new(p["selected"]["policy"].clone())?;
        policy.authorize(az::Input {
            actor: &actor,
            action: "inventory.read",
            resource: &request.resource,
            history: None,
            execution: None,
            time,
        })?;
        Ok(
            json!({"target":request.target,"profiles":p["profiles"],"policy":policy.identity(),"host_revision":p["revision"],"mode":"bounded_offline"}),
        )
    }
}
pub(crate) fn control_context(
    p: &Value,
    proof: &n::Record,
    request: &n::Record,
    time: az::Time,
) -> Result<Value> {
    fresh_lease(p, time)?;
    let actor = ev::caller(p, proof, time)?;
    let q = request.value();
    require(q["actor"] == actor["subject"], "authentication")?;
    let action = match q["action"].as_str() {
        Some("status") => "operation.read",
        Some("collect") => "operation.output.read",
        Some("cancel") => "operation.cancel",
        _ => return Err("unsupported_version"),
    };
    Ok(
        json!({"actor":actor,"target":p["trust"]["target"],"action":action,"resource":{"kind":"operation","owner":q["owner"]}}),
    )
}
