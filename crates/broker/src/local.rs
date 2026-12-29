//! M06 broker adapter. One network send; a timeout never issues or retries a permit.
use crate::{
    broker::Broker,
    decisions::require,
    plan::{
        CheckStage, Control, CurrentFacts, HostAuthority, RecoveryProof, Resolution, ResolvedPlan,
    },
    store::{DomainStore, Operation},
};
use climax_contracts::{
    canonical::{canonical, hex, raw_digest},
    schema::Record,
    wire::{digest, validate},
};
use climax_ipc::{self as ipc, Peer, Result, keys, need};
use serde_json::{Value, json};
use std::path::PathBuf;
// The serialized driver has returned. This is permission to observe the
// original attempt, never proof that the supervisor did not consume T1.
pub(crate) fn unobserved_issuance(op: &Operation) -> bool {
    let plan = op.plan().value();
    plan["schema"] == "climax.plan/2" && plan["components"]["helper"].is_null()
        && plan["components"]["pi"].is_null() && op.retry_actor().is_none()
        && !op.terminal() && !op.cancel_requested() && op.settlement().is_none()
        && op.attempts().last().is_some_and(|a|
            a.consumption().is_none() && a.receipt().is_none() && a.settlement().is_none())
}

pub(crate) fn revocation_slice<T>(pending: &mut Vec<T>, cursor: &mut usize, budget: usize) {
    if pending.is_empty() { *cursor = 0; return; }
    let count = pending.len();
    let start = *cursor % count;
    pending.rotate_left(start);
    let attempted = budget.min(count);
    pending.truncate(attempted);
    *cursor = (start + attempted) % count;
}
pub struct LocalSupervisor {
    path: PathBuf,
    peer: Peer,
    sender: Value,
    recipient: Value,
    floor: Option<Value>,
    fault: Option<String>,
    pi: Option<crate::pi::PiBridge>,
    revocation_cursor: usize,
    prestart_cursor: usize,
    pub(crate) waiting_prepare: Option<(tokio::net::UnixStream, String, tokio::time::Instant)>,
    // Only the foreground broker supplies this scheduling hint. It cannot
    // authorize a cancellation or change an operation's durable state.
    pub(crate) queued_cancel: Option<std::sync::Arc<tokio::sync::Notify>>,
}
impl LocalSupervisor {
    /// Trusted launcher configuration. Never accepted from a supervisor message.
    pub fn new(path: PathBuf, peer: Peer, sender: Value, recipient: Value) -> Result<Self> {
        validate(&sender, "component")?;
        validate(&recipient, "component")?;
        need(sender != recipient, "binding_mismatch")?;
        Ok(Self {
            path,
            peer,
            sender,
            recipient,
            floor: None,
            fault: None,
            pi: None,
            revocation_cursor: 0,
            prestart_cursor: 0,
            queued_cancel: None,
            waiting_prepare: None,
        })
    }
    /// Explicit inherited-channel configuration; once selected, Pi cannot fall back.
    pub async fn attach_pi(&mut self, root: &std::path::Path, cfg: &Value) -> Result<()> {
        need(self.pi.is_none(), "pi_already_bound")?;
        self.pi = Some(crate::pi::PiBridge::new(root, cfg, &self.recipient).await?);
        Ok(())
    }
    pub fn pi_floor(&self) -> Option<Value> {
        self.pi.as_ref().map(|p| p.floor())
    }
    pub async fn pi_replay<S: DomainStore, H: HostAuthority>(
        &mut self,
        b: &Broker<S>,
        q: &Record,
        host: &H,
    ) -> Result<Value> {
        let state = b.store().snapshot()?;
        let op = state.operation(&q.value()["owner"])?;
        host.authorize_control(
            op.plan(),
            if op.plan().value()["schema"] == "climax.plan/2" {
                Control::Reconcile
            } else {
                Control::Status
            },
        )?;
        need(
            q.value()["plan_hex"] == hex(op.plan().record().original_bytes()),
            "binding_mismatch",
        )?;
        self.pi
            .as_mut()
            .ok_or("pi_not_selected")?
            .replay(q.value())
            .await
    }
    pub fn synthetic_fault(&mut self, point: Option<String>) -> Result<()> {
        if let Some(p) = &point {
            need(
                [
                    "after-issue",
                    "after-send",
                    "before-consumption",
                    "after-consumption",
                    "after-settlement",
                    "after-retry-authorization",
                    "after-prestart",
                ]
                .contains(&p.as_str()),
                "invalid_fault",
            )?;
        }
        self.fault = point;
        Ok(())
    }
    fn fault(&self, p: &str) {
        if self.fault.as_deref() == Some(p) {
            std::process::abort();
        }
    }
    pub fn floor(&self) -> Option<&Value> {
        self.floor.as_ref()
    }
    /// Native user-facing control entrance. Sensitive physical collection and
    /// cancellation follow current issuer/host authorization; internal cleanup
    /// continues to use the original writer route independently.
    #[allow(clippy::too_many_arguments)]
    pub async fn control_authorized_online<S: DomainStore, H: HostAuthority>(
        &mut self,
        b: &mut Broker<S>,
        request: &climax_contracts::native::Record,
        evidence: &climax_contracts::native::Record,
        time: climax_contracts::authorization::Time,
        host: &H,
    ) -> Result<Value> {
        let authorized =
            b.control_online(b.store().snapshot()?.revision(), request, evidence, time)?;
        self.physical_authorized_control(b,request,authorized,host).await
    }
    /// Recovery uses fresh issuer authentication while preserving the original
    /// durable dispatch policy and the original physical operation owner.
    #[allow(clippy::too_many_arguments)]
    pub async fn control_authorized_recovery<S: DomainStore,H: HostAuthority>(
        &mut self,b:&mut Broker<S>,request:&climax_contracts::native::Record,
        evidence:&climax_contracts::native::Record,
        publication:&climax_host_channel::online::Publication,
        lease:Option<&climax_contracts::native::Record>,
        peer:&climax_host_channel::transport::AuthenticatedPeer,
        key:&climax_host_channel::SigningKey,time:climax_contracts::authorization::Time,host:&H,
    ) -> Result<Value> {
        self.control_authorized_recovery_with_resolution(b, request, evidence, publication, lease, peer, key, time, host, None).await
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn control_authorized_recovery_with_resolution<S: DomainStore,H: HostAuthority>(
        &mut self,b:&mut Broker<S>,request:&climax_contracts::native::Record,
        evidence:&climax_contracts::native::Record, publication:&climax_host_channel::online::Publication,
        lease:Option<&climax_contracts::native::Record>, peer:&climax_host_channel::transport::AuthenticatedPeer,
        key:&climax_host_channel::SigningKey,time:climax_contracts::authorization::Time,host:&H,
        resolution:Option<(&climax_host_channel::continuity::Query,&climax_host_channel::Signed)>,
    ) -> Result<Value> {
        let authorized=b.control_recovery_online_with_resolution(b.store().snapshot()?.revision(),request,evidence,
            publication,lease,peer,key,time,resolution)?;
        self.physical_authorized_control(b,request,authorized,host).await
    }
    pub(crate) async fn physical_authorized_control<S:DomainStore,H:HostAuthority>(
        &mut self,b:&mut Broker<S>,request:&climax_contracts::native::Record,mut authorized:Value,host:&H,
    ) -> Result<Value> {
        let q = request.value();
        if q["action"] == "status" {
            return Ok(authorized);
        }
        let state = b.store().snapshot()?;
        let op = state.operation(&q["owner"])?;
        let attempt = op
            .attempts()
            .last()
            .map(|a| ipc::text(&a.permit().value()["attempt_id"]))
            .transpose()?;
        if q["action"] == "collect" && attempt.is_none() {
            return Ok(authorized);
        }
        // A reply may be lost after the supervisor commits the pre-T1 fence.
        // Use the same attempt identity as admission and durable recovery.
        let attempt = attempt.map(str::to_owned)
            .unwrap_or_else(|| crate::production::attempt(&q["owner"]));
        // Online authorization has already committed this original cancellation.
        // A pending reply is valid only for an ordinary owner serviced by the
        // durable revocation pump. It proves neither physical delivery nor exit.
        let pending_cancel = q["action"] == "cancel" && op.cancel_requested() && !op.terminal()
            && self.pi.is_none() && op.plan().value()["components"]["pi"].is_null()
            && op.plan().value()["components"]["helper"].is_null()
            && op.plan().value()["components"]["supervisor"] == self.recipient
            && authorized["owner"] == q["owner"] && authorized["request_id"] == q["request_id"]
            && authorized["cancel_requested"] == true && authorized["termination_proven"] == false;
        let control = self.control_with_reply(
                b,
                &q["owner"],
                Command {
                    action: ipc::text(&q["action"])?,
                    attempt: &attempt,
                    request_id: ipc::text(&q["request_id"])?,
                    nonce: None,
                    actor: None,
                    cursor: ipc::uint(&q["cursor"])?,
                    stdin: &[],
                    pretty: false,
                },
                host,
                pending_cancel,
            );
        let result = if pending_cancel {
            match tokio::time::timeout(std::time::Duration::from_secs(1), control).await {
                Ok(Err(pending)) if pending=="cancel_reply_pending" => return Ok(json!({"authorization": authorized})),
                Ok(result) => result?,
                Err(_) => return Ok(json!({"authorization": authorized})),
            }
        } else {
            match control.await {
                // The endpoint verified this exact live cursor after authorization.
                // Return the existing no-page projection. Never turn generic
                // outcome uncertainty, a dead writer or a bad cursor into a poll.
                Err(e) if e == "endpoint_rejected:output_pending" && q["action"] == "collect"
                    && !op.terminal() && q.get("delivery_ack").is_none()
                    && authorized["owner"] == q["owner"] && authorized["cursor"] == q["cursor"]
                    && authorized["settlement"] == json!(op.settlement().map(Record::value))
                    && authorized["receipt"] == json!(op.attempts().last()
                        .and_then(|a| a.receipt()).map(Record::value)) => {
                    return Ok(json!({"authorization":authorized,"output_pending":true}));
                }
                other => other?,
            }
        };
        if q["action"] == "collect" {
            // Collection may have persisted its first receipt/T2. Preserve the
            // authorized owner, initiator, full plan and cursor, but project both
            // evidence records from the same post-collection original operation.
            // No second authorization, physical request or transaction is made.
            let snapshot = b.store().snapshot()?;
            let current = snapshot.operation(&q["owner"])?;
            authorized["receipt"] = json!(current.attempts().last()
                .and_then(|attempt| attempt.receipt()).map(Record::value));
            authorized["settlement"] = json!(current.settlement().map(Record::value));
        }
        // The public collection already carries the authenticated plan. Do not
        // echo the internal request (which hex-encodes that plan again) or the
        // diagnostic broker projection across the bounded client transport.
        let result = if q["action"] == "collect" { collected_projection(result) } else { result };
        Ok(json!({"authorization":authorized,"physical":result}))
    }
    /// Reconnect-safe cancellation pump. A learned revocation first persists in
    /// the broker; dispatch failures leave it pending, and never synthesize T2.
    pub async fn dispatch_revocations<S: DomainStore, H: HostAuthority>(
        &mut self,
        b: &mut Broker<S>,
        host: &H,
    ) -> Result<Vec<Value>> {
        self.dispatch_revocations_bounded(b, host, usize::MAX).await
    }
    /// One fairly selected attempt for the background owner loop. A queued
    /// read-only connection cannot preempt this bounded cancellation slice.
    pub async fn dispatch_revocation_slice<S: DomainStore, H: HostAuthority>(
        &mut self, b: &mut Broker<S>, host: &H,
    ) -> Result<Vec<Value>> {
        self.dispatch_revocations_bounded(b, host, 1).await
    }
    async fn dispatch_revocations_bounded<S: DomainStore, H: HostAuthority>(
        &mut self, b: &mut Broker<S>, host: &H, budget: usize,
    ) -> Result<Vec<Value>> {
        let mut pending = b
            .store()
            .snapshot()?
            .operations()
            .values()
            .filter(|o| {
                o.cancel_requested()
                    && !o.terminal()
                    && o.plan().value()["components"]["supervisor"] == self.recipient
                    && o.plan().value()["components"]["helper"].is_null()
            })
            .map(|o| {
                (
                    o.plan().value()["owner"].clone(),
                    // A v2 physical receipt already records the stop. Repeating
                    // its cancel ID just replays the pre-cleanup exchange. Even
                    // in recovery-only mode poll this exact attempt instead.
                    self.pi.is_none() && o.plan().value()["schema"] == "climax.plan/2"
                        && o.plan().value()["components"]["pi"].is_null()
                        && o.attempts().last().and_then(|a| a.receipt())
                            .is_some_and(|r| r.value()["facts"]["cancel"] == "requested"),
                    o.attempts()
                        .last()
                        .map(|a| {
                            a.permit().value()["attempt_id"]
                                .as_str()
                                .unwrap()
                                .to_owned()
                        })
                        .unwrap_or_else(|| crate::production::attempt(&o.plan().value()["owner"])),
                )
            })
            .collect::<Vec<_>>();
        revocation_slice(&mut pending, &mut self.revocation_cursor, budget);
        let mut results = Vec::new();
        for (owner, observe, attempt) in pending {
            // A continuously ready backlog must still yield to the caller's
            // custody, management and shutdown select arms. Cancellation keeps
            // every undispatched intent in the original durable operation.
            tokio::task::yield_now().await;
            // The supervisor checks cached control IDs before serving a
            // read-only status. A caller may have used any fixed ID for its
            // cancel. Only observations are fresh, the stop ID stays stable.
            let observation_id;
            let request_id = if observe {
                let mut nonce = [0u8; 16];
                if aws_lc_rs::rand::fill(&mut nonce).is_err() {
                    results.push(json!({"owner":owner,"dispatch":"pending","error":"entropy_unavailable"}));
                    continue;
                }
                observation_id = format!("revocation-status-{}", hex(&nonce));
                observation_id.as_str()
            } else { "policy-revocation" };
            let result = self
                .control(
                    b,
                    &owner,
                    Command {
                        action: if observe { "status" } else { "cancel" },
                        attempt: &attempt,
                        request_id,
                        nonce: None,
                        actor: None,
                        cursor: 0,
                        stdin: &[],
                        pretty: false,
                    },
                    host,
                )
                .await;
            results.push(match result {
                Ok(value) => json!({"owner":owner,"dispatch":"delivered","result":value}),
                Err(error) => json!({"owner":owner,"dispatch":"pending","error":error}),
            });
        }
        Ok(results)
    }
    async fn observe_issued<S: DomainStore, H: HostAuthority>(
        &mut self, b: &mut Broker<S>, op: &Operation, host: &H,
    ) -> Result<Value> {
        let owner = &op.plan().value()["owner"];
        let permit = op.attempts().last().ok_or("invalid_transition")?.permit();
        let attempt = ipc::text(&permit.value()["attempt_id"])?;
        let mut nonce = [0u8; 16];
        aws_lc_rs::rand::fill(&mut nonce).map_err(|_| "entropy_unavailable")?;
        for phase in ["observe", "proof"] {
            let id = format!("issued-{phase}-{}", hex(&nonce));
            let observation = self.control(b, owner, Command {
                action: "status", attempt, request_id: &id, nonce: None, actor: None,
                cursor: 0, stdin: &[], pretty: false,
            }, host).await?;
            let physical = &observation["physical"];
            if !physical["consumption"].is_null() || !physical["receipt"].is_null() {
                // control has reconciled the original evidence. A consumed
                // start must never be stopped because its reply went missing.
                return Ok(observation);
            }
            need(phase == "observe" && physical["response"]["state"] == "prepared"
                && physical["response"]["disposition"] == "status", "outcome_unknown")?;
            host.authorize_control(op.plan(), Control::Reconcile)?;
            // Only the physical writer can exclude a late start. It rechecks
            // the exact T1 and nonce and refuses a competing consumption.
            self.fence(op, attempt, Some(permit), Some("cancelled_before_start"),
                &raw_digest(b"original driver absent after permit")).await?;
            // Even a successful fence needs the original writer's receipt.
        }
        Err("outcome_unknown".into())
    }

    // Called only by the serialized idle owner after the fresh driver returns.
    pub(crate) async fn fence_abandoned_slice<S: DomainStore, H: HostAuthority>(
        &mut self, b: &mut Broker<S>, host: &H,
    ) -> Result<Vec<Value>> {
        let state = b.store().snapshot()?;
        let mut pending: Vec<_> = state.operations().values().filter(|op|
            (op.attempts().is_empty() || unobserved_issuance(op)) && !op.terminal() && !op.cancel_requested()
                && op.plan().value()["components"]["helper"].is_null()
                && op.plan().value()["components"]["supervisor"] == self.recipient).collect();
        revocation_slice(&mut pending, &mut self.prestart_cursor, 1);
        let Some(op) = pending.first() else { return Ok(vec![]); };
        let owner = &op.plan().value()["owner"];
        if unobserved_issuance(op) {
            return Ok(vec![match self.observe_issued(b, op, host).await {
                Ok(_) => json!({"owner":owner,"dispatch":"observed_issued"}),
                Err(error) => json!({"owner":owner,"dispatch":"pending","error":error}),
            }]);
        }
        let attempt = crate::production::attempt(owner);
        let reason = raw_digest(b"original driver absent before permit");
        let result = self.settle_prestart(b, op, state.revision(), &attempt, "preparation_failed",
            &reason, host).await;
        Ok(vec![match result {
            Ok(()) => json!({"owner":owner,"dispatch":"settled_prestart"}),
            Err(error) => json!({"owner":owner,"dispatch":"pending","error":error}),
        }])
    }
    /// Selected policy acknowledgement is distinct from cancellation delivery
    /// and from physical receipts. Call again after reconnect to drain pending work.
    #[allow(clippy::too_many_arguments)]
    pub async fn apply_online_publication<S: DomainStore, H: HostAuthority>(
        &mut self,
        b: &mut Broker<S>,
        revision: u64,
        publication: &climax_host_channel::online::Publication,
        peer: &climax_host_channel::transport::AuthenticatedPeer,
        key: &climax_host_channel::SigningKey,
        time: climax_contracts::authorization::Time,
        host: &H,
    ) -> Result<Value> {
        let ack = b.apply_online_policy(revision, publication, peer, key, time)?;
        let dispatch = self.dispatch_revocations(b, host).await?;
        Ok(json!({"application":ack,"cancellation":dispatch}))
    }
    pub async fn control<S: DomainStore, H: HostAuthority>(
        &mut self,
        b: &mut Broker<S>,
        owner: &Value,
        command: Command<'_>,
        host: &H,
    ) -> Result<Value> {
        self.control_with_reply(b, owner, command, host, false).await
    }

    async fn control_with_reply<S: DomainStore, H: HostAuthority>(
        &mut self,
        b: &mut Broker<S>,
        owner: &Value,
        command: Command<'_>,
        host: &H,
        pending_cancel: bool,
    ) -> Result<Value> {
        let (op, mut revision) = {
            let state = b.store().snapshot()?;
            (state.operation(owner)?.clone(), state.revision())
        };
        host.authorize_control(
            op.plan(),
            if op.plan().value()["schema"] == "climax.plan/2" {
                Control::Reconcile
            } else {
                Control::Status
            },
        )?;
        let mut cancelled = op.cancel_requested();
        let p = op.plan().value();
        need(
            p["components"]["broker"] == self.sender
                && p["components"]["supervisor"] == self.recipient,
            "stale_identity",
        )?;
        need(
            ["prepare", "start", "status", "cancel", "collect", "destroy"]
                .contains(&command.action),
            "schema_invalid",
        )?;
        validate(&json!(command.attempt), "id")?;
        validate(&json!(command.request_id), "id")?;
        validate(&json!(command.cursor), "uint")?;
        need(
            command.action == "collect" || command.cursor == 0,
            "schema_invalid",
        )?;
        need(command.stdin.len() <= 131072, "bounds_exceeded")?;
        if let Some(a) = op.attempts().last()
            && a.permit().value()["attempt_id"] != command.attempt
        {
            need(
                matches!(command.action, "prepare" | "start")
                    && op.retry_actor().is_some()
                    && op.retry_actor() == command.actor,
                "binding_mismatch",
            )?;
            host.authorize_retry_actor(op.plan(), command.actor.ok_or("authority_denied")?)?;
        }
        if command.action=="collect" {
            if let Some((attempt,actor))=crate::retry_collection::missing(&b.store().snapshot()?,owner)? {
                host.authorize_control(op.plan(),Control::Reconcile)?;
                let a=op.attempts().iter().find(|a|a.permit().value()["attempt_id"]==attempt).ok_or("collection_attempt")?;
                let (fence,floor)=self.fence_observed(&op,ipc::text(&attempt)?,Some(a.permit()),None,
                    &raw_digest(actor.as_bytes())).await?;
                b.store_mut().transaction(revision,|state| {
                    host.authorize_control(state.operation(owner)?.plan(),Control::Reconcile)?;
                    crate::retry_collection::record(state,owner,&attempt,&fence,&floor)
                })?;
                revision=b.store().snapshot()?.revision();
            }
        }
        if command.action == "destroy" {
            host.authorize_control(op.plan(), Control::Reconcile)?;
        }
        if command.action == "prepare" {
            crate::plan::verify(
                op.plan(),
                &op.t0().value()["locks"],
                host,
                CheckStage::Admission,
            )?;
        }
        let stream = if command.action == "start" {
            need(
                op.attempts().is_empty()
                    || (op.retry_actor().is_some() && op.retry_actor() == command.actor),
                "outcome_unknown",
            )?;
            // Authenticate the actual connection before creating any T1; retain
            // this very stream across issuance and delivery (no reconnect).
            Some(ipc::connect(&self.path, &self.peer).await?)
        } else {
            None
        };
        let permit = if command.action == "start" {
            self.peer.verify(stream.as_ref().ok_or("peer_denied")?)?;
            let now = ipc::now_ms()?;
            let mut expires = now + if p["schema"] == "climax.plan/2" { ipc::MAX_ONLINE_PERMIT_MS } else { 2000 };
            if p["schema"] == "climax.plan/2" {
                // Every short supported online/offline window produces a short
                // T1. A configurable session must not require a full default
                // permit window, and no parent deadline may be extended.
                let envelope=op.plan().online_evidence().ok_or("authentication")?;
                let lease=climax_contracts::native::Record::decode(
                    &climax_contracts::canonical::unhex(envelope.value()["payload_hex"].as_str().ok_or("schema_invalid")?)?,
                    if p["authority"]["evidence_kind"]=="bounded_offline" {"policy-lease"} else {"online-authorization"},true)?;
                expires=expires.min(lease.value()["validity"]["expires_ms"].as_i64().ok_or("schema_invalid")?)
                    .min(p["authority"]["actor"]["credential_expires_ms"].as_i64().ok_or("schema_invalid")?);
                if p["bounds"]["lifetime"]["kind"]=="bounded" {
                    expires=expires.min(p["bounds"]["lifetime"]["deadline_ms"].as_i64().ok_or("schema_invalid")?);
                }
            }
            let issued = b.issue(
                revision,
                owner,
                command.attempt,
                command.nonce.ok_or("missing_nonce")?,
                expires,
                command.actor,
                host,
            )?;
            revision += 1;
            self.fault("after-issue");
            Some(issued.record().clone())
        } else {
            None
        };
        if command.action == "cancel" {
            host.authorize_control(op.plan(), Control::Cancel)?;
            // The exact owner is already durably settled. Keep the original
            // authorization and receipt, without issuing another physical
            // request or inferring that this caller caused termination.
            if op.terminal() {
                return Ok(json!({"physical":null,"broker":projection(&op),"floor":self.floor}));
            }
            // Before issuance, fence any future start even if cancel delivery is lost.
            // After issuance, start is already permanently fenced. Mirror the actual
            // physical cancellation observation after delivery, so a late request
            // cannot rewrite an already exited receipt or strand broker settlement.
            if op.attempts().is_empty() {
                b.cancel(revision, owner, host)?;
                revision = b.store().snapshot()?.revision();
                cancelled = true;
            }
        }
        let mut request = json!({"schema":if p["schema"]=="climax.plan/2"{"climax.supervisor-request/2"}else{"climax.supervisor-request/1"},"action":command.action,"owner":owner,"attempt_id":command.attempt,
            "plan_hex":hex(op.plan().record().original_bytes()),"plan_digest":op.plan().digest(),"permit_hex":permit.as_ref().map(|p|hex(p.original_bytes())),"cursor":command.cursor,"request_id":command.request_id});
        if p["schema"] == "climax.plan/2" {
            request["authority_evidence_hex"] = json!(hex(op
                .plan()
                .online_evidence()
                .ok_or("authentication")?
                .original_bytes()));
            request["lease_derivation_hex"] = json!(op.plan().lease_derivation()?.map(|d|hex(d.original_bytes())));
        }
        let raw = if command.pretty {
            serde_json::to_vec_pretty(&request).map_err(ipc::err)?
        } else {
            canonical(&request)?
        };
        climax_contracts::wire::decode(&raw, "supervisor-request", false)?;
        let envelope = json!({"schema":if p["schema"]=="climax.plan/2"{"climax.local-call/2"}else{"climax.local-call/1"},"sender":self.sender,"recipient":self.recipient,"t0_hex":hex(op.t0().original_bytes()),"request_hex":hex(&raw),"stdin_hex":hex(command.stdin)});
        let pause_prepare = command.action == "prepare" && self.queued_cancel.is_some()
            && self.pi.is_none() && p["components"]["pi"].is_null() && p["components"]["helper"].is_null();
        let stream = match stream {
            None if !pause_prepare => Some(ipc::connect(&self.path, &self.peer).await?),
            other => other,
        };
        need(
            !(p["schema"] == "climax.plan/2" && self.pi.is_some()),
            "native_pi_not_selected",
        )?;
        let pi_request = if self.pi.is_some()
            && matches!(command.action, "start" | "cancel" | "collect")
        {
            let invocation = crate::pi::original_invocation(op.plan().record().original_bytes())?;
            let q = json!({"schema":"climax.pi-request/1","action":if command.action=="start"{"execute"}else{command.action},
                "owner":owner,"attempt_id":command.attempt,"plan_hex":request["plan_hex"],"plan_digest":request["plan_digest"],
                "invocation_hex":hex(&invocation),"invocation_digest":p["invocation_digest"],"permit_hex":request["permit_hex"],
                "worker":p["components"]["pi"],"cursor":command.cursor,"request_id":command.request_id});
            match self
                .pi
                .as_mut()
                .ok_or("pi_not_selected")?
                .begin(
                    &q,
                    if command.action == "start" {
                        p["bounds"]["lifetime"]["deadline_ms"]
                            .as_i64()
                            .ok_or("schema_invalid")?
                    } else {
                        ipc::now_ms()? + 3000
                    },
                )
                .await?
            {
                crate::pi::Begin::Forward => {}
                crate::pi::Begin::Complete(update) => {
                    // A Pi rejection is nonterminal; T1 and original ownership stay intact.
                    return Ok(
                        json!({"physical":null,"broker":projection(&b.status(owner,host)?),"request_hex":hex(&raw),"floor":self.floor,"pi_request_hex":hex(&canonical(&q)?),"pi_update":update}),
                    );
                }
            }
            Some(q)
        } else {
            None
        };
        // A separately authenticated, one-way physical stop can reach the
        // selected child while the Supervisor's sole writer is in SQLite or the
        // Book. It never acknowledges or replaces the original journal exchange.
        let stop = if command.action == "cancel" && op.cancel_requested() && !op.terminal()
            && self.pi.is_none() && p["components"]["pi"].is_null() && p["components"]["helper"].is_null()
            && let Some(issued) = op.attempts().last() {
            Some(canonical(&json!({"schema":"climax.local-issued-stop/1","sender":self.sender,
                "recipient":self.recipient,"permit_sha256":raw_digest(issued.permit().original_bytes())}))?)
        } else { None };
        let interruptible = (stop.is_some() || matches!(command.action, "start" | "collect")) && self.pi.is_none()
            && p["components"]["pi"].is_null() && p["components"]["helper"].is_null();
        let reply = if pause_prepare {
            self.prepare_reply(&envelope).await?
        } else {
            self.exchange_with_stop(stream.ok_or("invalid_transition")?, &envelope,
                command.action == "start", stop.as_deref(), interruptible, pending_cancel).await?
        };
        let floor = &reply["floor"];
        if !reply["error"].is_null() {
            need(reply["result"].is_null(), "schema_invalid")?;
            let error = format!("endpoint_rejected:{}", ipc::text(&reply["error"])?);
            if op.attempts().is_empty()
                && !op.terminal()
                && matches!(command.action, "prepare" | "cancel")
            {
                self.settle_prestart(
                    b,
                    &op,
                    revision,
                    command.attempt,
                    if cancelled {
                        "cancelled_before_start"
                    } else {
                        "preparation_failed"
                    },
                    &raw_digest(&canonical(&reply)?),
                    host,
                )
                .await?;
            }
            return Err(error);
        }
        let result = &reply["result"];
        bind_response(&request, result, &op)?;
        need(
            ipc::uint(&result["response"]["sequence"])? <= ipc::uint(&floor["sequence"])? * 4 + 2,
            "binding_mismatch",
        )?;
        if command.action == "cancel" && p["schema"] == "climax.plan/2" && !op.terminal()
            && result["receipt"].is_null() && result["consumption"].is_null()
            && let Some(a) = op.attempts().last()
            && a.consumption().is_none() && a.receipt().is_none()
        {
            host.authorize_control(op.plan(), Control::Reconcile)?;
            self.fence(&op, command.attempt, Some(a.permit()), Some("cancelled_before_start"),
                &raw_digest(&canonical(&reply)?)).await?;
            // Read the original writer's committed receipt. A lost fence reply
            // stays uncertain; a later cancel/collect recovers it without start.
            let id = format!("cancel-proof-{}", raw_digest(&raw));
            return Box::pin(self.control(b, owner, Command { action:"status", request_id:&id,
                attempt:command.attempt, nonce:None, actor:None, cursor:0, stdin:&[], pretty:false }, host)).await;
        }
        // Only these connection-verified records are eligible for the broker evidence seam.
        let consumption = if result["consumption"].is_null() {
            None
        } else {
            Some(climax_contracts::wire::record(
                result["consumption"].clone(),
                "consumption",
            )?)
        };
        let receipt = if result["receipt"].is_null() {
            None
        } else {
            Some(climax_contracts::wire::record(
                result["receipt"].clone(),
                "receipt",
            )?)
        };
        let verified = Evidence {
            host,
            consumption: consumption.as_ref(),
            receipt: receipt.as_ref(),
            absence: None,
            prestart: None,
        };
        if command.action == "start" {
            self.fault("before-consumption");
        }
        if let Some(c) = &consumption
            && op.attempts().last().and_then(|a| a.consumption()) != Some(c)
        {
            b.observe_consumption(revision, owner, c.clone(), &verified)?;
            revision += 1;
        }
        if command.action == "start" {
            self.fault("after-consumption");
        }
        if let Some(r) = &receipt
            && op.attempts().last().and_then(|a| a.receipt()) != Some(r)
        {
            if r.value()["facts"]["cancel"] != "none" && !cancelled {
                b.cancel(revision, owner, host)?;
                revision = b.store().snapshot()?.revision();
            }
            b.settle(revision, owner, r.clone(), &verified)?;
        }
        if op.attempts().is_empty()
            && !op.terminal()
            && (command.action == "cancel"
                || (command.action == "prepare" && result["response"]["disposition"] == "rejected"))
        {
            self.settle_prestart(
                b,
                &op,
                revision,
                command.attempt,
                if cancelled {
                    "cancelled_before_start"
                } else {
                    "preparation_failed"
                },
                &raw_digest(&canonical(&reply)?),
                host,
            )
            .await?;
        }
        if command.action == "start" {
            self.fault("after-settlement");
        }
        if command.action=="collect" {
            if result["response"]["disposition"]=="collected" && !op.attempts().is_empty() && !result["receipt"].is_null() {
                b.record_collection(owner,&json!(command.attempt),&result["response"]["output"],&result["receipt"],floor,host)?;
            } else if op.attempts().is_empty() {b.record_prestart_collection(owner,host)?;}
        } else {b.store_mut().retire_completion(owner)?;}
        let mut output = json!({"physical":result,"broker":projection(&b.status(owner,host)?),"request_hex":hex(&raw),"floor":floor});
        if let Some(q) = pi_request {
            output["pi_update"] = self
                .pi
                .as_mut()
                .ok_or("pi_not_selected")?
                .finish(&q, result)
                .await?;
            output["pi_request_hex"] = json!(hex(&canonical(&q)?));
        }
        Ok(output)
    }
    async fn exchange(
        &mut self,
        stream: tokio::net::UnixStream,
        envelope: &Value,
        start: bool,
    ) -> Result<Value> {
        self.exchange_with_stop(stream, envelope, start, None, false, false).await
    }
    async fn exchange_with_stop(&mut self, stream: tokio::net::UnixStream, envelope: &Value,
        start: bool, stop: Option<&[u8]>, interruptible: bool, pending_cancel: bool) -> Result<Value> {
        let raw_envelope = canonical(envelope)?;
        let reply = tokio::time::timeout(ipc::CALL_TIMEOUT, async {
            self.peer.verify(&stream)?;
            ipc::write_frame(&stream, &raw_envelope).await?;
            if let Some(notice) = stop && let Ok(signal) = ipc::connect(&self.path, &self.peer).await {
                // Only an already committed online cancellation may acknowledge
                // intent once both frames have been sent. The durable pump still
                // awaits and validates the physical reply on its own exchange.
                // Never project a floor, receipt or termination from this send.
                if ipc::write_frame(&signal, notice).await.is_ok() && pending_cancel {
                    return Err("cancel_reply_pending".into());
                }
            }
            if start {
                self.fault("after-send");
            }
            // The outer call deadline bounds supervisor processing. Once a reply
            // becomes readable, the frame deadline bounds partial-byte progress.
            let receive = async {
                stream.readable().await.map_err(ipc::err)?;
                ipc::read_frame(&stream).await
            };
            // Never interrupt issuance or a partial send. A lost reply after
            // the complete frame is recoverable from this exact T1. Drop this
            // disposable stream, never infer settlement or issue again.
            let reply = if interruptible && let Some(request) = &self.queued_cancel {
                tokio::select! {
                    biased;
                    response = receive => response?,
                    _ = request.notified() => return Err(if stop.is_some() {
                        // The control and independent notice have already had
                        // their send attempt. Only durable intent is known.
                        "cancel_reply_pending"
                    } else { "outcome_unknown" }.into()),
                }
            } else { receive.await? };
            self.peer.verify(&stream)?;
            ipc::decode(&reply)
        })
        .await
        .map_err(|_| "ipc_timeout")??;
        self.bind_reply(envelope, &raw_envelope, reply)
    }

    // Preparation is before T1. Hold the exact authenticated socket while a
    // priority control is served. A hint never cancels an admitted request.
    // Re-entry has already rechecked the plan and reconstructs its envelope.
    async fn prepare_reply(&mut self, envelope: &Value) -> Result<Value> {
        let raw = canonical(envelope)?;
        let digest = raw_digest(&raw);
        let (stream, deadline) = match self.waiting_prepare.take() {
            Some((stream, original, deadline)) => {
                need(digest == original, "binding_mismatch")?;
                (stream, deadline)
            }
            None => {
                let stream = ipc::connect(&self.path, &self.peer).await?;
                let deadline = tokio::time::Instant::now()+ipc::CALL_TIMEOUT;
                self.peer.verify(&stream)?;
                ipc::write_frame(&stream, &raw).await?;
                (stream, deadline)
            }
        };
        let notice = self.queued_cancel.as_ref().ok_or("invalid_transition")?;
        tokio::select! {
            biased;
            _ = tokio::time::sleep_until(deadline) => return Err("ipc_timeout".into()),
            _ = notice.notified() => {
                self.waiting_prepare = Some((stream, digest, deadline));
                return Err("prepare_reply_pending".into());
            }
            result = stream.readable() => result.map_err(ipc::err)?,
        }
        let bytes = tokio::time::timeout_at(deadline, ipc::read_frame(&stream)).await
            .map_err(|_|"ipc_timeout")??;
        self.peer.verify(&stream)?;
        self.bind_reply(envelope, &raw, ipc::decode(&bytes)?)
    }

    fn bind_reply(&mut self, envelope:&Value, raw_envelope:&[u8], reply:Value) -> Result<Value> {
        keys(
            &reply,
            &[
                "schema",
                "sender",
                "recipient",
                "request_digest",
                "floor",
                "result",
                "error",
            ],
        )?;
        need(
            reply["schema"]
                == if ["climax.local-call/2", "climax.local-fence-request/2", "climax.local-retire-result/2", "climax.local-result-size/2", "climax.local-result-output/2"]
                    .contains(&envelope["schema"].as_str().unwrap_or(""))
                {
                    "climax.local-reply/2"
                } else {
                    "climax.local-reply/1"
                }
                && reply["sender"] == self.recipient
                && reply["recipient"] == self.sender
                && reply["request_digest"] == raw_digest(raw_envelope),
            "binding_mismatch",
        )?;
        let floor = &reply["floor"];
        keys(floor, &["sequence", "digest"])?;
        validate(&floor["sequence"], "uint")?;
        validate(&floor["digest"], "digest")?;
        if let Some(old) = &self.floor {
            need(
                ipc::uint(&floor["sequence"])? >= ipc::uint(&old["sequence"])?
                    && (floor["sequence"] != old["sequence"] || floor == old),
                "stale_receipt_store",
            )?;
        }
        self.floor = Some(floor.clone());
        Ok(reply)
    }
    async fn result_request(&mut self, owner: &Value, schema: &str, attempt:Option<&str>) -> Result<Value> {
        validate(owner,"owner")?;
        let mut envelope=json!({"schema":schema,"sender":self.sender,
            "recipient":self.recipient,"owner":owner});
        if let Some(attempt)=attempt {envelope["attempt_id"]=json!(attempt);}
        let stream=tokio::net::UnixStream::connect(&self.path).await.map_err(ipc::err)?;
        let reply=self.exchange(stream,&envelope,false).await?;
        if let Some(error)=reply["error"].as_str() {
            return Err(error.into());
        }
        Ok(reply)
    }
    pub(crate) async fn result_bytes(&mut self, owner: &Value) -> Result<(usize, Value)> {
        let reply=self.result_request(owner,"climax.local-result-size/2",None).await?;
        keys(&reply["result"],&["retained_bytes"])?;
        let bytes=usize::try_from(ipc::uint(&reply["result"]["retained_bytes"])?).map_err(ipc::err)?;
        Ok((bytes,reply["floor"].clone()))
    }
    pub(crate) async fn retained_output(&mut self,owner:&Value,attempt:&str)->Result<Vec<Value>> {
        let reply=self.result_request(owner,"climax.local-result-output/2",Some(attempt)).await?;
        keys(&reply["result"],&["output"])?;
        Ok(reply["result"]["output"].as_array().ok_or("retention_output")?.clone())
    }
    pub(crate) async fn retire_completed(&mut self, owner: &Value) -> Result<Value> {
        let reply=self.result_request(owner,"climax.local-retire-result/2",None).await?;
        need(reply["result"]==json!({"retired":true}),"binding_mismatch")?;
        Ok(reply["floor"].clone())
    }
    /// Explicit original-owner recovery, never a retry inferred from transport loss.
    pub async fn authorize_retry<S: DomainStore, H: HostAuthority>(
        &mut self,
        b: &mut Broker<S>,
        owner: &Value,
        actor: &str,
        host: &H,
    ) -> Result<Value> {
        let state = b.store().snapshot()?;
        let op = state.operation(owner)?.clone();
        let revision = state.revision();
        need(
            !op.terminal() && !op.cancel_requested() && op.retry_actor().is_none(),
            "invalid_transition",
        )?;
        let a = op.attempts().last().ok_or("invalid_transition")?;
        host.authorize_control(op.plan(), Control::Reconcile)?;
        validate(&json!(actor), "id")?;
        host.authorize_retry_actor(op.plan(), actor)?;
        let current = crate::plan::verify(
            op.plan(),
            &op.t0().value()["locks"],
            host,
            CheckStage::Recovery,
        )?;
        need(
            current.now_ms - crate::decisions::num(&current.authority["max_clock_skew_ms"])
                >= crate::decisions::num(&a.permit().value()["expires_ms"]),
            "outcome_unknown",
        )?;
        let r = &op.plan().value()["bounds"]["recovery"];
        need(
            r["classification"] == "query_before_retry"
                && r["query_contract"] == ipc::absence_query()
                && r["absent_predicate"] == ipc::absence_predicate(),
            "authority_denied",
        )?;
        let attempt = ipc::text(&a.permit().value()["attempt_id"])?;
        let (fence,floor) = self
            .fence_observed(
                &op,
                attempt,
                Some(a.permit()),
                None,
                &raw_digest(actor.as_bytes()),
            )
            .await?;
        let proof = RecoveryProof {
            owner: owner.clone(),
            plan_digest: op.plan().digest(),
            attempt_id: attempt.into(),
            actor: actor.into(),
            proof_ref: raw_digest(&canonical(&fence)?),
            query_contract: r["query_contract"].clone(),
            absent_predicate: r["absent_predicate"].clone(),
        };
        let verified = Evidence {
            host,
            consumption: None,
            receipt: None,
            absence: Some(&proof),
            prestart: None,
        };
        b.authorize_retry_observed(revision, owner, proof.clone(), &verified, Some((&fence,&floor)))?;
        self.fault("after-retry-authorization");
        Ok(
            json!({"broker":projection(&b.status(owner,host)?),"proof_ref":proof.proof_ref,"fence":fence}),
        )
    }
    #[allow(clippy::too_many_arguments)]
    async fn settle_prestart<S: DomainStore, H: HostAuthority>(
        &mut self,
        b: &mut Broker<S>,
        op: &Operation,
        revision: u64,
        attempt: &str,
        disposition: &str,
        reason: &str,
        host: &H,
    ) -> Result<()> {
        need(
            op.attempts().is_empty() && !op.terminal(),
            "outcome_unknown",
        )?;
        host.authorize_control(op.plan(), Control::Reconcile)?;
        let fence = self
            .fence(op, attempt, None, Some(disposition), reason)
            .await?;
        let disposition = ipc::text(&fence["request"]["disposition"])?;
        let proof_ref = raw_digest(&canonical(&fence)?);
        let facts = json!({"start":"not_started","exit":"not_applicable","output":"proven","truncated":false,"cleanup":"proven","residue":"none","publication":"not_applicable","semantic":"not_required","cancel":if disposition=="cancelled_before_start"{"confirmed"}else{"none"},"absence_proof":proof_ref,"transfer_receipt":null});
        let reason = ipc::text(&fence["request"]["reason_digest"])?;
        let witness = Prestart {
            facts: &facts,
            reason,
            disposition,
        };
        let verified = Evidence {
            host,
            consumption: None,
            receipt: None,
            absence: None,
            prestart: Some(witness),
        };
        b.prestart_with_original_fence(revision, &op.plan().value()["owner"], disposition,
            reason, facts.clone(), &verified, Some(&fence))?;
        self.fault("after-prestart");
        Ok(())
    }
    async fn fence(
        &mut self,
        op: &Operation,
        attempt: &str,
        permit: Option<&Record>,
        disposition: Option<&str>,
        reason: &str,
    ) -> Result<Value> {
        Ok(self.fence_observed(op,attempt,permit,disposition,reason).await?.0)
    }
    async fn fence_observed(
        &mut self,op:&Operation,attempt:&str,permit:Option<&Record>,
        disposition:Option<&str>,reason:&str,
    )->Result<(Value,Value)> {
        let p = op.plan().value();
        need(
            p["components"]["broker"] == self.sender
                && p["components"]["supervisor"] == self.recipient,
            "stale_identity",
        )?;
        let retry = permit.is_some() && disposition.is_none();
        let q = json!({"schema":if p["schema"]=="climax.plan/2"{"climax.local-fence-request/2"}else{"climax.local-fence-request/1"},"sender":self.sender,"recipient":self.recipient,"kind":if retry{"retry"}else{"prestart"},"plan_hex":hex(op.plan().record().original_bytes()),"t0_hex":hex(op.t0().original_bytes()),"permit_hex":permit.map(|p|hex(p.original_bytes())),"attempt_id":attempt,"disposition":disposition,"reason_digest":reason,"query_contract":if retry{p["bounds"]["recovery"]["query_contract"].clone()}else{Value::Null},"absent_predicate":if retry{p["bounds"]["recovery"]["absent_predicate"].clone()}else{Value::Null}});
        let stream = ipc::connect(&self.path, &self.peer).await?;
        let mut reply = self.exchange(stream, &q, false).await?;
        let mut expected = q.clone();
        // Historical direct cancellations and revocations used fixed labels.
        // After an exact mismatch, only inspect an existing pre-T1 proof.
        // Never issue another fence or mask a missing history/transport error.
        if permit.is_none() && disposition == Some("cancelled_before_start")
            && attempt == crate::production::attempt(&p["owner"]) {
            for label in ["revoked-before-t1", "cancel-before-t1"] {
                if reply["error"] != "binding_mismatch" || !reply["result"].is_null() { break; }
                expected["attempt_id"] = json!(label);
                let mut lookup = expected.clone();
                lookup["kind"] = json!("inspect_prestart");
                let stream = ipc::connect(&self.path, &self.peer).await?;
                reply = self.exchange(stream, &lookup, false).await?;
            }
        }
        if !reply["error"].is_null() {
            need(reply["result"].is_null(), "schema_invalid")?;
            return Err(format!("endpoint_rejected:{}", ipc::text(&reply["error"])?));
        }
        let f = &reply["result"];
        keys(
            f,
            &[
                "schema",
                "request",
                "writer",
                "owner",
                "plan_digest",
                "t0_sequence",
                "sequence",
                "observed_ms",
                "no_consumption",
                "dispatch_fenced",
                "cleanup",
                "residue",
            ],
        )?;
        validate(&f["request"]["reason_digest"], "digest")?;
        validate(&f["sequence"], "positive")?;
        validate(&f["observed_ms"], "uint")?;
        need(
            f["schema"]
                == if p["schema"] == "climax.plan/2" {
                    "climax.local-fence/2"
                } else {
                    "climax.local-fence/1"
                }
                && ipc::matches_original_fence(&f["request"], &expected)
                && f["writer"] == self.recipient
                && f["owner"] == p["owner"]
                && f["plan_digest"] == op.plan().digest()
                && f["t0_sequence"] == op.t0().value()["sequence"]
                && ipc::uint(&f["sequence"])? <= ipc::uint(&reply["floor"]["sequence"])?
                && f["no_consumption"] == true
                && f["dispatch_fenced"] == true
                && f["cleanup"] == "proven"
                && f["residue"] == "none",
            "binding_mismatch",
        )?;
        if let Some(permit) = permit.filter(|_| retry) {
            need(
                f["observed_ms"].as_i64().ok_or("schema_invalid")?
                    - crate::decisions::num(&p["authority"]["max_clock_skew_ms"])
                    >= crate::decisions::num(&permit.value()["expires_ms"]),
                "outcome_unknown",
            )?;
        }
        Ok((f.clone(),reply["floor"].clone()))
    }
}
pub struct Command<'a> {
    pub action: &'a str,
    pub attempt: &'a str,
    pub request_id: &'a str,
    pub nonce: Option<&'a str>,
    pub actor: Option<&'a str>,
    pub cursor: u64,
    pub stdin: &'a [u8],
    pub pretty: bool,
}
/// Keep the verified physical result and current owner status for authorized
/// collection. Encoded plans, requests and duplicated helper output belong to
/// the internal exchange, not another copy in the public result frame.
pub(crate) fn collected_projection(value: Value) -> Value {
    let broker = ["owner", "outcome", "terminal", "cancel_requested", "attempts",
        "settlement", "prestart", "retry_actor"].into_iter()
        .map(|key| (key.to_owned(), value["broker"][key].clone()))
        .collect::<serde_json::Map<String, Value>>();
    json!({"physical":value["physical"], "broker":broker, "floor":value["floor"]})
}
pub fn projection(op: &Operation) -> Value {
    json!({"owner":op.plan().value()["owner"],"plan_hex":hex(op.plan().record().original_bytes()),"t0_hex":hex(op.t0().original_bytes()),"outcome":op.outcome(),"terminal":op.terminal(),"cancel_requested":op.cancel_requested(),"attempts":op.attempts().len(),"settlement":op.settlement().map(Record::value),"prestart":op.prestart().map(Record::value),"retry_actor":op.retry_actor(),"last_permit":op.attempts().last().map(|a|a.permit().value())})
}
/// Port of M01's supervisor control correlation, without changing the frozen corpus.
fn bind_response(q: &Value, result: &Value, op: &Operation) -> Result<()> {
    keys(result, &["response", "receipt", "consumption"])?;
    let r = &result["response"];
    let p = op.plan().value();
    validate(r, "supervisor-response")?;
    for k in [
        "action",
        "request_id",
        "owner",
        "attempt_id",
        "plan_digest",
        "cursor",
    ] {
        need(q[k] == r[k], "binding_mismatch")?;
    }
    need(
        r["writer"] == p["components"]["supervisor"] && r["terminal"] == false,
        "binding_mismatch",
    )?;
    let a = ipc::text(&q["action"])?;
    let disposition = ipc::text(&r["disposition"])?;
    let state = ipc::text(&r["state"])?;
    let allowed: &[&str] = match a {
        "prepare" => &["prepared", "rejected"],
        "start" => &["start_observed", "rejected"],
        "status" => &["status"],
        "cancel" => &["cancel_requested", "cancel_absent", "rejected"],
        "collect" => &["collected", "rejected"],
        "destroy" => &["destroyed", "rejected"],
        _ => return Err("schema_invalid".into()),
    };
    need(allowed.contains(&disposition), "invalid_transition")?;
    let receipt = &result["receipt"];
    let consumption = &result["consumption"];
    if receipt.is_null() {
        need(
            r["receipt_digest"].is_null() && consumption.is_null(),
            "binding_mismatch",
        )?;
    } else {
        validate(receipt, "receipt")?;
        if receipt["facts"]["start"] == "not_started" {
            need(p["schema"] == "climax.plan/2" && consumption.is_null(), "binding_mismatch")?;
            crate::decisions::unconsumed_cancellation(receipt)?;
        } else {
            validate(consumption, "consumption")?;
            need(receipt["consumption_digest"] == digest("consumption", consumption)?, "binding_mismatch")?;
        }
        need(
            r["receipt_digest"] == digest("receipt", receipt)?
                && receipt["owner"] == q["owner"]
                && receipt["attempt_id"] == q["attempt_id"]
                && receipt["plan_digest"] == q["plan_digest"]
                && receipt["invocation_digest"] == p["invocation_digest"]
                && receipt["writer"] == p["components"]["supervisor"]
                && receipt["writer_role"] == "supervisor",
            "binding_mismatch",
        )?;
        need(
            ipc::uint(&receipt["sequence"])? <= ipc::uint(&r["sequence"])?,
            "binding_mismatch",
        )?;
        for stream in ["stdout", "stderr"] {
            need(
                ipc::uint(&receipt[stream]["retained_bytes"])?
                    <= ipc::uint(&p["bounds"]["limits"][format!("{stream}_bytes")])?,
                "bounds_exceeded",
            )?;
        }
    }
    if disposition == "prepared" {
        need(
            state == "prepared" && receipt.is_null(),
            "invalid_transition",
        )?;
    }
    if disposition == "start_observed" {
        need(
            ["possible_start", "running", "exited"].contains(&state),
            "invalid_transition",
        )?;
    }
    if disposition == "cancel_absent" {
        need(state == "absent" && receipt.is_null(), "invalid_transition")?;
    }
    if state == "exited" {
        need(
            receipt["facts"]["start"] == "started"
                && ["zero", "nonzero", "signal"].contains(&ipc::text(&receipt["facts"]["exit"])?),
            "invalid_transition",
        )?;
    }
    if state == "destroyed" || disposition == "destroyed" {
        need(
            state == "destroyed"
                && (receipt.is_null()
                    && (op.attempts().is_empty()
                        || op.attempts().last().is_some_and(|a| a.recovery().is_some()))
                    || receipt["facts"]["cleanup"] == "proven"
                        && receipt["facts"]["residue"] == "none"),
            "unsafe_destruction",
        )?;
    }
    let out = &r["output"];
    if disposition == "collected" {
        need(
            !out.is_null()
                && out["cursor"] == q["cursor"]
                && r["output_digest"] == digest("output", out)?,
            "binding_mismatch",
        )?;
        let nonempty = out["stdout_hex"] != "" || out["stderr_hex"] != "";
        need(
            ipc::uint(&out["next_cursor"])? == ipc::uint(&out["cursor"])? + u64::from(nonempty)
                && (nonempty || out["eof"] == true),
            "invalid_transition",
        )?;
        if out["eof"] == true {
            need(receipt["facts"]["output"] == "proven", "invalid_transition")?;
        }
        for stream in ["stdout", "stderr"] {
            need(
                ipc::text(&out[format!("{stream}_hex")])?.len() / 2
                    <= ipc::uint(&p["bounds"]["limits"][format!("{stream}_bytes")])? as usize,
                "bounds_exceeded",
            )?;
        }
    } else {
        need(
            out.is_null() && r["output_digest"].is_null(),
            "invalid_transition",
        )?;
    }
    if a != "collect" {
        need(q["cursor"] == 0, "invalid_transition")?;
    }
    Ok(())
}
struct Prestart<'a> {
    facts: &'a Value,
    reason: &'a str,
    disposition: &'a str,
}
struct Evidence<'a, H> {
    host: &'a H,
    consumption: Option<&'a Record>,
    receipt: Option<&'a Record>,
    absence: Option<&'a RecoveryProof>,
    prestart: Option<Prestart<'a>>,
}
impl<H: HostAuthority> HostAuthority for Evidence<'_, H> {
    fn authenticate_retry(&self, r: &Record, b: &[u8]) -> climax_contracts::Result<()> {
        self.host.authenticate_retry(r, b)
    }
    fn resolve(&self, r: &Record) -> climax_contracts::Result<Resolution> {
        self.host.resolve(r)
    }
    fn current(
        &self,
        p: &ResolvedPlan,
        l: &Value,
        s: CheckStage,
    ) -> climax_contracts::Result<CurrentFacts> {
        self.host.current(p, l, s)
    }
    fn authorize_control(&self, p: &ResolvedPlan, c: Control) -> climax_contracts::Result<()> {
        self.host.authorize_control(p, c)
    }
    fn verify_evidence(&self, p: &ResolvedPlan, e: &Record) -> climax_contracts::Result<()> {
        if let Some(witness) = &self.prestart {
            let v = e.value();
            return require(
                e.definition() == "prestart-evidence"
                    && v["owner"] == p.value()["owner"]
                    && v["plan_digest"] == p.digest()
                    && v["writer"] == p.value()["components"]["broker"]
                    && v["facts"] == *witness.facts
                    && v["reason_digest"] == witness.reason
                    && v["disposition"] == witness.disposition
                    && v["no_t1_issued"] == true
                    && v["dispatch_absent"] == true,
                "authority_denied",
            );
        }
        require(
            self.consumption == Some(e) || self.receipt == Some(e),
            "authority_denied",
        )?;
        require(
            e.value()["owner"] == p.value()["owner"]
                && (e.definition() != "receipt" || e.value()["plan_digest"] == p.digest()),
            "binding_mismatch",
        )
    }
    fn compare_legacy(&self, c: &Record, b: &[u8]) -> climax_contracts::Result<bool> {
        self.host.compare_legacy(c, b)
    }
    fn verify_absence(&self, p: &ResolvedPlan, r: &RecoveryProof) -> climax_contracts::Result<()> {
        require(
            self.absence == Some(r) && r.owner == p.value()["owner"] && r.plan_digest == p.digest(),
            "outcome_unknown",
        )
    }
    fn authorize_retry_actor(&self, p: &ResolvedPlan, a: &str) -> climax_contracts::Result<()> {
        self.host.authorize_retry_actor(p, a)
    }
}

#[cfg(test)]
#[path = "local_recovery_tests.rs"]
mod recovery_tests;

#[cfg(test)]
mod revocation_fairness_tests {
    use super::revocation_slice;
    #[test]
    fn one_failed_pending_operation_cannot_starve_later_operations() {
        let mut cursor = 0;
        let mut attempted = Vec::new();
        for _ in 0..6 {
            // All remain pending, as after a disconnected physical owner.
            let mut pending = vec!["first", "second", "third"];
            revocation_slice(&mut pending, &mut cursor, 1);
            assert_eq!(pending.len(), 1);
            attempted.extend(pending);
        }
        assert_eq!(attempted, ["first", "second", "third", "first", "second", "third"]);
        let mut changed = vec!["only"];
        revocation_slice(&mut changed, &mut cursor, 1);
        assert_eq!(changed, ["only"]);
        let mut empty: Vec<()> = vec![];
        revocation_slice(&mut empty, &mut cursor, 1);
        assert_eq!(cursor, 0);
    }
}
