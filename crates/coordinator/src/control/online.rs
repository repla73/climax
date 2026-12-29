//! Model-1 issuer and protected idle observations. Effecting calls resolve the
//! current credential and complete policy; idle probes use only its applied head.
use super::*;
use climax_contracts::{authorization as az, native as n};
use climax_host_channel::{sign_native, transport::AuthenticatedPeer};

const MAX_IDLE_CREDENTIAL_EXPIRIES: usize = 32;

/// Exact-plan approval is a protected verifier dependency, never a wire flag.
pub trait PlanApproval {
    fn verify(&self, actor: &Value, plan: &n::Record, time: Time) -> Result<()>;
}
impl ControlAuthority {
    /// Earliest retained security deadline not yet covered by the existing
    /// durable clock floor. This deliberately enumerates semantic fields; an
    /// arbitrary timestamp in a plan, history record or diagnostics is not an
    /// authority expiry. No expiry ledger or new durable format is introduced.
    pub fn next_idle_expiry_ms(&self) -> Option<u64> {
        use climax_contracts::validity::{self, Validity};
        // floor() reads the writer-owned in-memory commit identity; it does not
        // inspect SQLite or the protected files. Issuance metadata changes this
        // sequence even when the policy control_revision is unchanged.
        let sequence = self.store.floor().sequence;
        if let Some((cached_sequence, next)) = self.idle_expiry_cache.get()
            && cached_sequence == sequence { return next; }
        let state = &self.store.state;
        let mut next = None;
        let mut retain = |expiry: u64| {
            if expiry > state.last_now_ms {
                next = Some(next.map_or(expiry, |old: u64| old.min(expiry)));
            }
        };
        // Already authenticated v2 credential deadlines remain scheduled even
        // after stream closure or an offline transition. They are live process
        // knowledge only; a restart discards registrations not yet committed.
        for expiry in &self.idle_credential_expiries { retain(*expiry); }
        // Newly introduced policy/session scheduling is online-only. Legacy
        // offline instances never register credentials and acquire no new wake.
        if state.installation.mode != Mode::Online {
            self.idle_expiry_cache.set(Some((sequence, next)));
            return next;
        }
        // Include revoked local records too: the old time()/recovery_time()
        // crossing guard retained those deadlines, and revocation is not a
        // reason to weaken their restart protection.
        for session in state.sessions.values() {
            retain(session.expires_ms);
            if let Some(expiry) = session.provider_expires_ms { retain(expiry); }
        }
        for admission in state.local_admissions.values() {
            if let Ok(Validity::ExpiresAt { expires_ms }) = admission.request.lifetime() {
                retain(expires_ms);
            }
        }
        for entitlement in state.entitlements.values().filter(|e| !e.revoked) {
            if let Ok(Validity::ExpiresAt { expires_ms }) = validity::entitlement(&entitlement.contract) {
                retain(expires_ms);
            }
        }
        for profile in state.profiles.values().filter(|p| !p.retired) {
            if let Some(expiry) = profile.contract["verification_expires_ms"].as_u64() { retain(expiry); }
            if let Some(expiry) = profile.overlap_expires_ms { retain(expiry); }
        }
        if let Some(configuration) = &state.configuration {
            for connection in configuration.desired.connections.values().filter(|c| c.enabled) {
                if let Validity::ExpiresAt { expires_ms } = &connection.validity { retain(*expires_ms); }
                if let Some(profile) = configuration.desired.profiles.get(&connection.profile)
                    && let Validity::ExpiresAt { expires_ms } = &profile.validity { retain(*expires_ms); }
            }
        }
        // A mode-changing native commit folds the existing offline renewal
        // slot's peak into this same field. Never filter peaks by current mode,
        // revocation, generation or enrollment status.
        for host in state.hosts.values() {
            if let Some(expiry) = host.last_evidence_expiry_ms { retain(expiry); }
        }
        self.idle_expiry_cache.set(Some((sequence, next)));
        next
    }

    /// Persist all crossed retained expiries together, without publishing a new
    /// policy revision or cancelling already authorized running operations.
    pub fn process_idle_expiry(&mut self, time: Time) -> Result<()> {
        self.observe_time(time)?;
        self.persist_idle_expiry(time)
    }
    pub(super) fn persist_idle_expiry(&mut self, time: Time) -> Result<()> {
        if self.next_idle_expiry_ms().is_some_and(|expiry| expiry <= time.now_ms) {
            let mut next = self.store.state.clone();
            next.last_now_ms = time.now_ms;
            self.store.commit_recovery_metadata(next, &self.signing)?;
        }
        // Actual native commits may already cover a registration. Reclaim
        // those bounded process-local slots without changing durable state.
        let floor = self.store.state.last_now_ms;
        self.idle_credential_expiries.retain(|expiry| *expiry > floor);
        Ok(())
    }

    /// Record a first-rejection deadline obtained from the authenticated v2
    /// transport while it is valid. Distinct pending deadlines are bounded and
    /// overflow fails before publication; duplicate registration is write-silent.
    /// This is not a durable certificate ledger or authority for a failed login.
    pub fn register_idle_credential_expiry(&mut self, peer: &AuthenticatedPeer, host: &str,
        expiry_ms: u64, time: Time) -> Result<()>
    {
        self.observe_time(time)?;
        self.validate_host_peer(peer, host)?;
        require((1..=9_007_199_254_740_991).contains(&expiry_ms), "schema_invalid")?;
        // First reclaim due registrations via their one existing-format commit,
        // so saturation cannot discard an already observed expiry crossing.
        self.persist_idle_expiry(time)?;
        if expiry_ms > self.store.state.last_now_ms && !self.idle_credential_expiries.contains(&expiry_ms) {
            require(self.idle_credential_expiries.len() < MAX_IDLE_CREDENTIAL_EXPIRIES, "backpressure")?;
            self.idle_credential_expiries.insert(expiry_ms);
            self.idle_expiry_cache.set(None);
        }
        // The mailbox may be delivered just after the previously authenticated
        // deadline. Persist that observed crossing before releasing any reply.
        self.persist_idle_expiry(time)
    }

    /// Recheck only the enrolled binding after a transport wait. This neither
    /// observes a clock nor processes expiries; the following native operation
    /// retains its original protected time, signature and commit checks.
    pub fn validate_host_peer(&self, peer: &AuthenticatedPeer, host: &str) -> Result<()> {
        let record = self.store.state.hosts.get(host).ok_or("unknown_host")?;
        require(peer.fingerprint() == record.registration.channel_fingerprint, "authentication")
    }

    /// Protected, process-fresh idle observation. None is a mandatory full
    /// Policy/apply/Applied/echo exchange, including when the requested head is
    /// unchanged but an evidence exposure peak remains ahead of durable time.
    pub fn host_idle_head(
        &mut self,
        peer: &AuthenticatedPeer,
        host: &str,
        time: Time,
    ) -> Result<Option<climax_host_channel::idle::PolicyHead>> {
        self.store.healthy_observation()?;
        self.observe_checked_time(time)?;
        self.validate_host_peer(peer, host)?;
        self.persist_observed_expiry(time)?;
        let state = &self.store.state;
        let installation = &state.installation;
        let host_record = &state.hosts[host];
        if !installation.initialized || installation.maintenance || installation.issuer_fenced
            || installation.mode != Mode::Online || host_record.revoked
            || !host_record.registration.supported_modes.contains("online")
            || host_record.last_application_observed_ms.is_none()
            || host_record.accepted_generation != Some(installation.authority_generation)
            || host_record.applied_revision != Some(installation.control_revision)
            || host_record.last_evidence_expiry_ms.is_some_and(|expiry| expiry > state.last_now_ms)
        { return Ok(None); }
        let Some(publication) = state.outbox.get(&publication_key(installation.control_revision, host)) else {
            return Ok(None);
        };
        if !publication.applied || publication.policy.is_none()
            || host_record.applied_digest.as_ref() != Some(&publication.digest)
        { return Ok(None); }
        // The canonical signed publication was validated at the native commit.
        // Copy only its compact identity, never the policy image or a signature.
        Ok(Some(climax_host_channel::idle::PolicyHead {
            authority_id: installation.authority_id.clone(),
            authority_generation: installation.authority_generation,
            target: host_record.registration.enrollment["target"].clone(),
            control_revision: installation.control_revision,
            update_digest: publication.digest.clone(),
        }))
    }

    /// Query authentication only: no execution or disclosure grant. The broker
    /// and the subsequent original-history status authorization enforce read.
    pub fn authorize_retry_query(&mut self, actor:&Actor, query:&climax_host_channel::retry_owner::Query, time:Time) -> Result<Signed> {
        use climax_host_channel::retry_owner::{Admission,Validity,ADMISSION_DOMAIN};
        query.validate()?;
        self.recovery_time(time)?;
        self.online_recovery_target(&query.target)?;
        let actor=self.online_actor(actor,time)?;
        query.subject(&actor["subject"])?;
        let expires=(time.now_ms+30_000).min(number(&actor["credential_expires_ms"])?);
        let admission=Admission{schema:"climax.retry-owner-query-admission/1".into(),query_digest:query.digest()?,
            policy:self.selected_online_policy(&query.target)?.identity().clone(),actor,target:query.target.clone(),
            validity:Validity{issued_ms:time.now_ms,not_before_ms:time.now_ms.checked_sub(time.uncertainty_ms).ok_or("untrusted_time")?,expires_ms:expires}};
        admission.validate(query)?;
        let signed=self.signing.sign(ADMISSION_DOMAIN,&admission)?;
        self.recovery_issuance(&query.target,expires,time)?;
        Ok(signed)
    }
    /// Verify the host's immutable retry/history association before any outward
    /// owner disclosure, then issue the existing current-authorized status.
    pub fn authorize_retry_owner(&mut self, actor:&Actor, query:&climax_host_channel::retry_owner::Query, signed:&Signed, time:Time) -> Result<Value> {
        use climax_host_channel::retry_owner::{Context,CONTEXT_DOMAIN};
        query.validate()?;
        self.recovery_time(time)?;
        self.online_recovery_target(&query.target)?;
        let current=self.online_actor(actor,time)?;
        query.subject(&current["subject"])?;
        let host=self.store.state.hosts.get(string(&query.target["host_ref"])?).ok_or("unknown_host")?;
        let context:Context=signed.verify(CONTEXT_DOMAIN,&host.registration.evidence_key)?;
        context.validate(query,&current["subject"])?;
        let history:Value=context.history.verify(climax_host_channel::online::HISTORY_DOMAIN,&host.registration.evidence_key)?;
        require(history["target"]==query.target && history["owner"]==context.owner,"scope_changed")?;
        let scope=&query.selector.scope;
        require(scope["host_ref"]==history["target"]["host_ref"]
            && (scope["kind"]!="workspace" || scope["workspace_ref"]==history["workspace"]["workspace_ref"]),"scope_changed")?;
        let request=json!({"schema":"climax.ingress-control/2","action":"status","owner":context.owner,
            "actor":current["subject"],"request_id":query.request_id,"cursor":0,"auth_evidence_ref":"retry-owner-query"});
        let record=n::Record::from_value(request.clone(),"ingress-control")?;
        let authorization=self.authorize_operation(actor,&record,&context.history,time)?;
        Ok(json!({"request":request,"authorization":authorization.value(),"context":{
            "subject":context.subject,"selector":context.selector,"target":query.target,
            "owner":context.owner,"original_request_fingerprint":context.original_request_fingerprint}}))
    }
    pub(super) fn online_actor(&self, actor: &Actor, time: Time) -> Result<Value> {
        self.actor_for_action(actor, time, false)
    }
    fn actor_for_action(&self, actor: &Actor, time: Time, directory: bool) -> Result<Value> {
        let mut a = authenticate(&self.store.state, actor, time)?;
        // Execution plans and control proofs also reach retained Supervisor
        // readers. Never project directory privileges into those records.
        if !directory {
            a.ceiling.retain(|action| !FILE_ACTIONS.contains(&action.as_str()));
        }
        let s = &self.store.state;
        let m = s.eligible(&a.principal)?;
        let (link, profile, application, expires) = match &actor.authentication {
            Authentication::Local { uid, .. } => {
                let l = s
                    .links
                    .values()
                    .find(|l| l["status"] == "active" && l["account"] == local_account(s, *uid))
                    .ok_or("authentication")?;
                (
                    json!({"id":l["id"],"generation":l["generation"]}),
                    json!({"id":"native-local","generation":s.recovery_generation.to_string()}),
                    Value::Null,
                    time.now_ms.checked_add(60_000).ok_or("untrusted_time")?,
                )
            }
            Authentication::Session { verifier, .. } => {
                let c = s.sessions.get(verifier).ok_or("authentication")?;
                (
                    json!({"id":c.link_id,"generation":c.link_generation}),
                    json!({"id":c.profile_id,"generation":c.profile_generation}),
                    if c.local_admission.is_some() && !self.dedicated_tunnel_session(actor) { Value::Null } else { json!({"id":c.application,"session_ref":hash(format!("climax.session-reference/1\0{verifier}").as_bytes()),"generation":c.session_generation.to_string()}) },
                    c.expires_ms,
                )
            }
        };
        let value = json!({"schema":"climax.authenticated-actor/1","subject":s.subject(&a.principal),
            "principal_generation":m.principal["generation"],"membership_revision":m.membership["revision"],
            "link":link,"profile":profile,"application":application,"credential_ceiling":a.ceiling,"credential_expires_ms":expires});
        n::validate(&value, "actor")?;
        Ok(value)
    }
    /// Non-effecting current context for constructing a final plan for approval.
    /// It is neither signed evidence nor host admission permission.
    pub fn execution_context(
        &mut self,
        actor: &Actor,
        resource: &Value,
        target: &Value,
        bounds: &Value,
        time: Time,
    ) -> Result<az::Decision> {
        self.time(time)?;
        self.online_target(target)?;
        let actor = self.online_actor(actor, time)?;
        self.selected_online_policy(target)?.authorize(az::Input {
            actor: &actor,
            action: "execution.submit",
            resource,
            history: None,
            execution: Some(az::Execution { target, bounds }),
            time: az::Time {
                now_ms: time.now_ms,
                skew_ms: time.uncertainty_ms,
            },
        })
    }
    pub(super) fn selected_online_policy(&self, target: &Value) -> Result<az::Policy> {
        let state = &self.store.state;
        let publication = state
            .outbox
            .get(&publication_key(
                state.installation.control_revision,
                string(&target["host_ref"])?,
            ))
            .ok_or("unready")?;
        let value = publication
            .policy
            .clone()
            .ok_or("native_publication_required")?;
        require(
            hash(&az::snapshot_bytes(&value)?) == publication.update.policy_digest,
            "binding_mismatch",
        )?;
        az::Policy::new(value)
    }
    pub(super) fn online_target(&self, target: &Value) -> Result<()> {
        n::validate(target, "target")?;
        let s = &self.store.state;
        let host = string(&target["host_ref"])?;
        let h = s.hosts.get(host).ok_or("unknown_host")?;
        require(
            !h.revoked
                && h.registration.enrollment["target"] == *target
                && h.accepted_generation == Some(s.installation.authority_generation)
                && h.applied_revision == Some(s.installation.control_revision)
                && h.registration.supported_modes.contains("online")
                && s.installation.mode == Mode::Online,
            "unready",
        )
    }
    /// Original-owner recovery needs current action-specific permission, not a
    /// declaration that a newer dispatch policy was durably selected by a host.
    /// New execution continues through online_target's applied-revision fence.
    fn online_recovery_target(&self,target:&Value) -> Result<()> {
        n::validate(target,"target")?;
        let state=&self.store.state;
        let host=state.hosts.get(string(&target["host_ref"])?).ok_or("unknown_host")?;
        require(!host.revoked && host.registration.enrollment["target"]==*target
            && host.accepted_generation==Some(state.installation.authority_generation)
            && host.registration.supported_modes.contains("online")
            && state.installation.mode==Mode::Online,"unready")
    }
    fn recovery_time(&mut self,time:Time) -> Result<()> {
        self.observe_time(time)?;
        let state=&self.store.state;
        if state.sessions.values().any(|s|s.local_admission.is_some() && s.expires_ms>state.last_now_ms && s.expires_ms<=time.now_ms)
            || state.local_admissions.values().any(|a|a.request.lifetime().is_ok_and(|v|matches!(v,climax_contracts::validity::Validity::ExpiresAt{expires_ms} if expires_ms>state.last_now_ms && expires_ms<=time.now_ms))) {
            let mut next=state.clone();next.last_now_ms=time.now_ms;
            self.store.commit_recovery_metadata(next,&self.signing)?;
        }
        Ok(())
    }
    fn recovery_issuance(&mut self,target:&Value,expires:u64,time:Time) -> Result<()> {
        let mut next=self.store.state.clone();
        let host=next.hosts.get_mut(string(&target["host_ref"])?).ok_or("unknown_host")?;
        host.last_evidence_expiry_ms=Some(host.last_evidence_expiry_ms.unwrap_or(0).max(expires));
        next.last_now_ms=time.now_ms;
        self.store.commit_recovery_metadata(next,&self.signing)
    }
    pub(super) fn issuance(&mut self, target: &Value, expires: u64, time: Time) -> Result<()> {
        // Retain the maximum actually issued validity before releasing signatures.
        // This metadata does not change policy identity or manufacture a receipt.
        let mut next = self.store.state.clone();
        let h = next
            .hosts
            .get_mut(string(&target["host_ref"])?)
            .ok_or("unknown_host")?;
        h.last_evidence_expiry_ms = Some(h.last_evidence_expiry_ms.unwrap_or(0).max(expires));
        next.last_now_ms = time.now_ms;
        self.store.commit(next, &self.signing)
    }
    // Only the configured, authenticated service route used by managed Home
    // can acquire or retire a proof. A local, human or raw request cannot
    // select this behavior by choosing an id. Ordinary rights still apply.
    fn home_service(&self, actor: &Actor) -> bool {
        self.dedicated_tunnel_session(actor)
            && self.local_session_record(actor).is_some_and(|session| {
                self.store.state.configuration.as_ref().is_some_and(|config| {
                    config.desired.connections.values().any(|c| {
                        c.application == session.application && c.transport == "cloudflare_tunnel"
                            && c.settings["authentication"]["profile"]["token_type"]
                                == "cloudflare-access-service/1"
                    })
                })
            })
    }

    /// Exact request-bound standing evidence, or approved final-plan evidence.
    pub fn authorize_execution(
        &mut self,
        actor: &Actor,
        request: &n::Record,
        plan: Option<&n::Record>,
        approval: Option<&dyn PlanApproval>,
        time: Time,
    ) -> Result<n::Record> {
        self.time(time)?;
        require(request.definition() == "public-request", "schema_invalid")?;
        let admission_actor = actor;
        let mut actor = self.online_actor(actor, time)?;
        if let Some(plan) = plan {
            let candidate = &plan.value()["authority"]["actor"];
            n::validate(candidate, "actor")?;
            require(
                number(&candidate["credential_expires_ms"])?
                    <= number(&actor["credential_expires_ms"])?,
                "authentication",
            )?;
            actor["credential_expires_ms"] = candidate["credential_expires_ms"].clone();
            require(actor == *candidate, "authentication")?;
        }
        let q = request.value();
        // Managed profiles constrain even advanced canonical/raw requests. This
        // never creates permission: normal grants and host ceilings follow.
        if let Some(session) = self.local_session_record(admission_actor)
            && let Some(config) = &self.store.state.configuration
            && let Some(c) = config.desired.connections.values().find(|c| c.application == session.application)
        {
            let p = &config.desired.profiles[&c.profile];
            p.validity.contains(0, time.now_ms, time.uncertainty_ms)?;
            az::within(&q["bounds"], &p.bounds).map_err(|_| "config_profile_ceiling")?;
            for key in ["host_ref", "host_generation", "workspace", "run_as", "profile", "broker"] {
                require(q["target_identity"][key] == p.identity[key], "config_profile_target")?;
            }
            require(q["invocation"]["cwd"]["path"] == p.workspace, "config_profile_workspace")?;
        }
        let i = &q["target_identity"];
        let target = json!({"host_ref":i["host_ref"],"host_generation":i["host_generation"],"broker_ref":i["broker"]["ref"],"broker_generation":i["broker"]["generation"]});
        self.online_target(&target)?;
        require(
            i["principal"] == actor["subject"]
                && i["principal_generation"] == actor["principal_generation"]
                && i["membership_revision"] == actor["membership_revision"]
                && i["authority_generation"].as_str()
                    == Some(
                        self.store
                            .state
                            .installation
                            .authority_generation
                            .to_string()
                            .as_str(),
                    ),
            "binding_mismatch",
        )?;
        let resource = if i["workspace"].is_null() {
            json!({"kind":"host","host_ref":i["host_ref"],"host_generation":i["host_generation"],"include_descendants":false})
        } else {
            json!({"kind":"workspace","host_ref":i["host_ref"],"host_generation":i["host_generation"],"workspace_ref":i["workspace"]["ref"],"workspace_generation":i["workspace"]["generation"]})
        };
        if self.dedicated_tunnel_session(admission_actor) {
            self.local_resource(admission_actor, &resource, time)?;
        }
        let policy = self.selected_online_policy(&target)?;
        let decision = policy.authorize(az::Input {
            actor: &actor,
            action: "execution.submit",
            resource: &resource,
            history: None,
            execution: Some(az::Execution {
                target: &target,
                bounds: &q["bounds"],
            }),
            time: az::Time {
                now_ms: time.now_ms,
                skew_ms: time.uncertainty_ms,
            },
        })?;
        let entitlement = decision.entitlement.ok_or("entitlement_required")?;
        let fingerprint = n::digest_v2("request", q)?;
        let managed = n::home_call(&q["retry"]).is_some();
        if managed {
            require(self.home_service(admission_actor) && plan.is_none(), "authentication")?;
        }
        let (id, binding) = if let Some(p) = plan {
            let id = string(&p.value()["authority"]["evidence_id"])?;
            require(!id.starts_with(n::HOME_CALL) && !id.starts_with(n::HOME_RELEASE), "binding_mismatch")?;
            n::request_plan(request, p)?;
            require(
                p.value()["authority"]["actor"] == actor
                    && p.value()["authority"]["policy"] == *policy.identity()
                    && p.value()["authority"]["entitlement"] == entitlement,
                "binding_mismatch",
            )?;
            az::within(&p.value()["bounds"], &q["bounds"])?;
            if entitlement["approval"] == "exact_plan" {
                approval
                    .ok_or("approval_required")?
                    .verify(&actor, p, time)?;
            }
            (
                string(&p.value()["authority"]["evidence_id"])?.to_owned(),
                json!({"kind":"plan","request_contract":"climax.public-request/2","request_digest":fingerprint,"plan_contract":"climax.plan/2","plan_digest":n::digest_v2("plan",p.value())?}),
            )
        } else {
            require(entitlement["approval"] == "standing", "approval_required")?;
            (
                if managed { format!("{}{}", n::HOME_CALL, random_id()?) } else { random_id()? },
                json!({"kind":"request","request_contract":"climax.public-request/2","request_digest":fingerprint}),
            )
        };
        let expires = climax_contracts::validity::entitlement(&entitlement)?.cap(
            (time.now_ms + 30_000).min(number(&actor["credential_expires_ms"])?));
        let start = time
            .now_ms
            .checked_sub(time.uncertainty_ms)
            .ok_or("untrusted_time")?;
        time.interval(start, expires)?;
        let record = n::Record::from_value(
            json!({"schema":"climax.online-authorization/1","id":id,
            "key_ref":hash(&self.signing.public_key()),"policy":policy.identity(),"actor":actor,"target":target,
            "action":"execution.submit","resource":resource,"binding":binding,"approval":entitlement["approval"],"entitlement":entitlement,
            "validity":{"issued_ms":time.now_ms,"not_before_ms":start,"expires_ms":expires}}),
            "online-authorization",
        )?;
        let envelope = sign_native(&self.signing, &record)?;
        self.issuance(&target, expires, time)?;
        Ok(envelope)
    }
    /// Protected enrolled transport fetch; no installation permission is inferred
    /// from a browser or arbitrary host name. The peer is made only by mTLS.
    pub fn host_publication(
        &mut self,
        peer: &AuthenticatedPeer,
        host: &str,
        time: Time,
    ) -> Result<climax_host_channel::online::Publication> {
        self.recovery_time(time)?;
        let s = &self.store.state;
        let h = s.hosts.get(host).ok_or("unknown_host")?;
        require(
            peer.fingerprint() == h.registration.channel_fingerprint,
            "authentication",
        )?;
        let update = h
            .revocation_update
            .clone()
            .or_else(|| {
                s.outbox
                    .get(&publication_key(s.installation.control_revision, host))
                    .map(|p| p.signed.clone())
            })
            .ok_or("unknown_publication")?;
        Ok(climax_host_channel::online::Publication {
            schema: "climax.online-policy-publication/1".into(),
            channel_binding: peer.binding().into(),
            update,
            policy: if h.revoked {
                None
            } else {
                Some(
                    self.selected_online_policy(&h.registration.enrollment["target"])?
                        .value()
                        .clone(),
                )
            },
        })
    }
}
impl ControlAuthority {
    pub fn authorize_host_action(
        &mut self,
        actor: &Actor,
        request: climax_host_channel::online::ActionRequest,
        time: Time,
    ) -> Result<Signed> {
        use climax_host_channel::online::{ACTION_DOMAIN, ActionAuthorization};
        self.time(time)?;
        request.validate()?;
        self.local_resource(actor, &request.resource, time)?;
        self.online_target(&request.target)?;
        let actor = self.actor_for_action(actor, time, request.file.is_some())?;
        let policy = self.selected_online_policy(&request.target)?;
        policy.authorize(az::Input {
            actor: &actor,
            action: &request.action,
            resource: &request.resource,
            history: None,
            execution: None,
            time: az::Time {
                now_ms: time.now_ms,
                skew_ms: time.uncertainty_ms,
            },
        })?;
        let expires = (time.now_ms + 30_000).min(number(&actor["credential_expires_ms"])?);
        let target = request.target.clone();
        let a = ActionAuthorization {
            schema: "climax.host-action-authorization/1".into(),
            id: random_id()?,
            key_ref: hash(&self.signing.public_key()),
            policy: policy.identity().clone(),
            actor,
            request_digest: hash(&encode(&request)?),
            request,
            issued_ms: time.now_ms,
            not_before_ms: time.now_ms - time.uncertainty_ms,
            expires_ms: expires,
        };
        a.validate()?;
        let signed = self.signing.sign(ACTION_DOMAIN, &a)?;
        self.issuance(&target, expires, time)?;
        Ok(signed)
    }
    /// Original initiator/owner facts are authenticated by the physical host,
    /// not supplied as an administrator's or frontend's account hint.
    pub fn authorize_operation(
        &mut self,
        actor: &Actor,
        request: &n::Record,
        history: &Signed,
        time: Time,
    ) -> Result<n::Record> {
        self.recovery_time(time)?;
        require(request.definition() == "ingress-control", "schema_invalid")?;
        let q = request.value();
        let mut matching = self.store.state.hosts.values().filter(|h| {
            h.registration.enrollment["target"]["broker_ref"] == q["owner"]["broker_ref"]
                && h.registration.enrollment["target"]["broker_generation"]
                    == q["owner"]["broker_generation"]
        });
        let h = matching.next().ok_or("unknown_host")?;
        require(matching.next().is_none(), "ambiguous_host")?;
        let context: Value = history.verify(
            climax_host_channel::online::HISTORY_DOMAIN,
            &h.registration.evidence_key,
        )?;
        let fields = [
            "schema",
            "owner",
            "initiator",
            "target",
            "workspace",
            "plan_digest",
            "not_before_ms",
            "expires_ms",
        ];
        require(
            context.as_object().is_some_and(|o| {
                o.len() == fields.len() && fields.iter().all(|k| o.contains_key(*k))
            }),
            "schema_invalid",
        )?;
        if context["initiator"]["schema"] == "climax.native-subject/1" {
            n::validate(&context["initiator"], "native-subject")?;
        } else {
            climax_contracts::schema::validate(&context["initiator"], "principal")?;
        }
        scalar(string(&context["plan_digest"])?, "digest")?;
        if !context["workspace"].is_null() {
            n::validate(&context["workspace"], "resource")?;
        }
        let target = h.registration.enrollment["target"].clone();
        self.online_recovery_target(&target)?;
        require(
            context["schema"] == "climax.operation-context/1"
                && context["owner"] == q["owner"]
                && context["target"] == target,
            "binding_mismatch",
        )?;
        time.interval(
            number(&context["not_before_ms"])?,
            number(&context["expires_ms"])?,
        )?;
        require(
            number(&context["expires_ms"])? - number(&context["not_before_ms"])? <= 60_000,
            "expired",
        )?;
        if self.dedicated_tunnel_session(actor) {
            let scope = if context["workspace"].is_null() {
                json!({"kind":"host","host_ref":target["host_ref"],"host_generation":target["host_generation"],"include_descendants":false})
            } else { context["workspace"].clone() };
            self.local_resource(actor, &scope, time)?;
        }
        let id = if n::home_release(q) {
            require(self.home_service(actor), "authentication")?;
            format!("{}{}", n::HOME_RELEASE, string(&context["plan_digest"])?)
        } else {
            random_id()?
        };
        let actor = self.online_actor(actor, time)?;
        require(q["actor"] == actor["subject"], "authentication")?;
        let action = match string(&q["action"])? {
            "status" => "operation.read",
            "collect" => "operation.output.read",
            "cancel" => "operation.cancel",
            _ => return Err("unsupported_version"),
        };
        let resource = json!({"kind":"operation","owner":q["owner"]});
        let policy = self.selected_online_policy(&target)?;
        let history = az::History {
            owner: &context["owner"],
            initiator: &context["initiator"],
            target: &target,
            workspace: if context["workspace"].is_null() {
                None
            } else {
                Some(&context["workspace"])
            },
        };
        policy.authorize(az::Input {
            actor: &actor,
            action,
            resource: &resource,
            history: Some(&history),
            execution: None,
            time: az::Time {
                now_ms: time.now_ms,
                skew_ms: time.uncertainty_ms,
            },
        })?;
        let expires = (time.now_ms + 30_000).min(number(&actor["credential_expires_ms"])?);
        let record = n::Record::from_value(
            json!({"schema":"climax.online-authorization/1","id":id,"key_ref":hash(&self.signing.public_key()),
            "policy":policy.identity(),"actor":actor,"target":target,"action":action,"resource":resource,
            "binding":{"kind":"control","request_contract":"climax.ingress-control/2","request_digest":n::digest_v2("request",q)?,"owner":q["owner"],"request_id":q["request_id"],"cursor":q["cursor"]},
            "entitlement":null,"approval":"not_applicable","validity":{"issued_ms":time.now_ms,"not_before_ms":time.now_ms-time.uncertainty_ms,"expires_ms":expires}}),
            "online-authorization",
        )?;
        n::bind_control(&record, request)?;
        let result = sign_native(&self.signing, &record)?;
        self.recovery_issuance(&target, expires, time)?;
        Ok(result)
    }
}
