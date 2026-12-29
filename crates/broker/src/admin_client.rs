//! Broker-side administrative lifecycle. One helper owner, no speculative replay.
use super::{authorization, bind_evidence};
use crate::{
    admin_transport::{Deployment, Lifecycle, PolicySource, Session}, broker::Broker, decisions,
    local::{Command, projection}, plan::{CheckStage, Control, CurrentFacts, HostAuthority, RecoveryProof, Resolution, ResolvedPlan},
    store::{DomainStore, Operation},
};
use climax_contracts::{canonical::{canonical, hex, raw_digest, unhex}, native as n, schema::Record, wire::digest};
use climax_ipc::{Result, err, keys, need};
use serde_json::{Value, json};

pub struct Client {
    deployment: Deployment,
    policy: PolicySource,
    lifecycle: Lifecycle,
    active: Option<(Value, Session)>,
    revocation_cursor: usize,
    prestart_cursor: usize,
}
impl Client {
    pub fn new(deployment: Deployment, policy: PolicySource) -> Self {Self {deployment,policy,lifecycle:Lifecycle::default(),active:None,revocation_cursor:0,prestart_cursor:0}}
    pub fn deployment(&self)->&Deployment{&self.deployment}
    // Never move a live helper stream into a timed or preemptible background
    // exchange. The launcher sends its final frame without a status query.
    pub(crate) async fn retention_ready(&mut self)->Result<bool> {
        let Some((_,session))=self.active.as_mut() else {return Ok(true);};
        match session.retention_ready() {
            Ok(ready)=>Ok(ready),
            Err(_)=>{
                // A broken channel cannot prove completion. As in call_with_detail,
                // retire only that monitor and let a later poll inspect its owner.
                let (_,broken)=self.active.take().ok_or("admin_owner_channel_lost")?;
                broken.retire().await?;
                Ok(false)
            }
        }
    }
    pub(crate) fn quiescent(&self)->Result<bool> {
        Ok(self.active.is_none() && self.lifecycle.quiescent()?)
    }
    pub(crate) fn fence(&self)->Result<()> {self.lifecycle.fence()}
    pub(crate) fn release(&self)->Result<()> {self.lifecycle.release()}
    pub(crate) fn stop_after_fence(&self)->Result<()> {
        need(self.active.is_none(),"admin_owner_busy")?;
        self.lifecycle.stop_after_fence()
    }
    fn envelope(op:&Operation,action:&str,request_id:&str,permit:Option<&Record>)->Result<Value>{
        let q=permit.map(|p|authorization(op.plan(),p)).transpose()?;
        Ok(json!({"schema":"climax.admin-call/2","action":action,"request_id":request_id,
            "plan_hex":hex(op.plan().record().original_bytes()),
            "authorization_hex":q.as_ref().map(|q|hex(q.original_bytes())),
            "t0_hex":hex(op.t0().original_bytes()),
            "minimum_receipt_hex":op.attempts().last().and_then(|a|a.receipt()).map(|r|hex(r.original_bytes())),
            "observations":[],"handle_roles":[],"prestart":null,"reservation":null}))
    }
    async fn call(&mut self,op:&Operation,action:&str,id:&str,permit:Option<&Record>)->Result<Value>{
        self.call_with_detail(op,action,id,permit,None).await
    }
    async fn call_with_detail(&mut self,op:&Operation,action:&str,id:&str,permit:Option<&Record>,
        detail:Option<Value>)->Result<Value>{
        let mut reconnect=false;
        if let Some((owner,mut session))=self.active.take() {
            if owner==op.plan().value()["owner"] && ["status","collect","cancel"].contains(&action) {
                match session.control(action).await {
                    Ok(value)=>{
                        if !session.complete(){self.active=Some((owner,session));}
                        return Ok(value);
                    }
                    Err(_)=>{
                        // A broken channel cannot establish absence or justify a
                        // second start. Retire only this owned monitor and reopen
                        // the exact durable owner with a read-only status request.
                        session.retire().await?;
                        reconnect=true;
                    }
                }
            } else {
                if !session.complete() {
                    if let Err(error)=session.control("status").await {
                        session.retire().await?;
                        return Err(error);
                    }
                }
                if !session.complete(){self.active=Some((owner,session));return Err("admin_busy".into());}
            }
        }
        let observed_action=if reconnect {"status"}else{action};
        let mut envelope=Self::envelope(op,observed_action,id,permit)?;
        if observed_action=="fence_prestart" {envelope["prestart"]=detail.ok_or("admin_prestart_request")?;}
        else if observed_action=="reserve" {envelope["reservation"]=detail.ok_or("admin_reservation_request")?;}
        let result=Session::spawn(&self.deployment,envelope,op.plan().value(),self.policy.clone(),self.lifecycle.clone()).await;
        let session=match result {
            Ok(session)=>session,
            Err(original) if action=="start"=>{
                // T1 was already committed by the broker. Even if the admission
                // acknowledgement was lost, recovery never invokes start again.
                let recovery=Self::envelope(op,"status",id,permit)?;
                match Session::spawn(&self.deployment,recovery,op.plan().value(),self.policy.clone(),self.lifecycle.clone()).await {
                    Ok(session)=>session,
                    Err(_)=>return Err(original),
                }
            }
            Err(error)=>return Err(error),
        };
        let result=session.latest()?.clone();
        if action=="start" && !session.complete(){self.active=Some((op.plan().value()["owner"].clone(),session));}
        Ok(result)
    }
    async fn result_request(&mut self,op:&Operation,action:&str)->Result<Value> {
        let mut envelope=Self::envelope(op,action,"completed-result-maintenance",None)?;
        // The retirement reply can be retried after the original was already
        // removed. Its authority is the authenticated original Broker owner.
        envelope["minimum_receipt_hex"]=Value::Null;
        if let Some((owner,mut session))=self.active.take() {
            if !session.complete() {
                match session.control("status").await {
                    Ok(_) if session.complete()=>(),
                    Ok(_)=>{
                        self.active=Some((owner,session));
                        return Err("admin_busy".into());
                    }
                    Err(error)=>{session.retire().await?;return Err(error);}
                }
            }
        }
        let session=Session::spawn(&self.deployment,envelope,op.plan().value(),
            self.policy.clone(),self.lifecycle.clone()).await?;
        Ok(session.latest()?["evidence"].clone())
    }
    pub(crate) async fn result_bytes(&mut self,op:&Operation)->Result<(usize,Value)> {
        let proof=self.result_request(op,"inspect_result").await?;
        let bytes=usize::try_from(climax_ipc::uint(&proof["retained_bytes"])?).map_err(err)?;
        let floor=climax_helper::admin::Floor::decode(&proof["floor"]).map_err(err)?;
        Ok((bytes,floor.value()))
    }
    pub(crate) async fn retained_output(&mut self,op:&Operation)->Result<Vec<Value>> {
        let proof=self.result_request(op,"read_result").await?;
        Ok(proof["output"].as_array().ok_or("retention_output")?.clone())
    }
    pub(crate) async fn retire_completed(&mut self,op:&Operation)->Result<Value> {
        let proof=self.result_request(op,"retire_result").await?;
        need(proof["retired"]==true,"admin_retention_binding")?;
        let floor=climax_helper::admin::Floor::decode(&proof["floor"]).map_err(err)?;
        Ok(floor.value())
    }
    pub async fn control<S:DomainStore,H:HostAuthority>(&mut self,b:&mut Broker<S>,owner:&Value,
        command:Command<'_>,host:&H)->Result<Value>{
        let op=b.store().snapshot()?.operation(owner)?.clone();
        host.authorize_control(op.plan(),Control::Reconcile)?;
        let p=op.plan().value();
        need(self.deployment.owns_physical_plan(p),"admin_foreign_owner")?;
        need(["prepare","start","status","collect","cancel"].contains(&command.action),"unsupported_action")?;
        need(command.stdin.is_empty() && !command.pretty,"admin_invocation")?;
        if command.action!="collect"{need(command.cursor==0,"schema_invalid")?;}
        if command.action=="prepare"{
            need(op.attempts().is_empty() && !op.terminal(),"outcome_unknown")?;
            let prepared=match crate::plan::verify(op.plan(),&op.t0().value()["locks"],host,CheckStage::Admission) {
                Ok(_)=>self.call(&op,"prepare",command.request_id,None).await.and_then(|response| {
                    need(response["stage"]=="prepared"&&response["evidence"].is_null(),"admin_prepare_response")?;
                    Ok(response)
                }),
                Err(error)=>Err(error.into()),
            };
            if let Err(error)=prepared {
                self.settle_prestart(b,owner,command.request_id,&raw_digest(error.as_bytes()),host).await?;
                return Err(error);
            }
            return Ok(json!({"physical":null,"broker":projection(&b.status(owner,host)?),"admin_prepared":true}));
        }
        let mut issued=None;
        if command.action=="start"{
            need(op.attempts().is_empty() && !op.terminal() && command.actor.is_none(),"outcome_unknown")?;
            if let Some((active_owner,mut session))=self.active.take(){
                if !session.complete() {
                    if let Err(error)=session.control("status").await {
                        session.retire().await?;
                        return Err(error);
                    }
                }
                if !session.complete(){self.active=Some((active_owner,session));return Err("admin_busy".into());}
            }
            self.deployment.check()?;
            need(self.deployment.enabled(),"admin_disabled")?;
            need(self.deployment.policy()["schema"]=="climax.admin-launcher-policy/2","admin_reservation_required")?;
            crate::plan::verify(op.plan(),&op.t0().value()["locks"],host,CheckStage::Admission)?;
            let nonce=command.nonce.ok_or("missing_nonce")?;
            // A transport/storage error has no refusal interpretation. Lost
            // replies retain the exact reservation and never reach issue.
            let response=self.call_with_detail(&op,"reserve",command.request_id,None,
                Some(json!({"attempt_id":command.attempt,"nonce":nonce}))).await?;
            if let Some(refusal)=capacity_refusal(op.plan().value(),op.t0().value(),
                command.attempt,nonce,&response["evidence"])? {
                self.settle_capacity_refusal(b,owner,refusal,host)?;
                return Err("admin_capacity".into());
            }
            let now=host.online_clock()?;
            let envelope=op.plan().online_evidence().ok_or("authentication")?;
            let evidence=n::Record::decode(&unhex(envelope.value()["payload_hex"].as_str().ok_or("schema_invalid")?)?,
                "online-authorization",true)?;
            let expires=now.now_ms.saturating_add(20_000)
                .min(evidence.value()["validity"]["expires_ms"].as_u64().ok_or("expired")?)
                .min(p["authority"]["actor"]["credential_expires_ms"].as_u64().ok_or("expired")?)
                .min(p["bounds"]["lifetime"]["deadline_ms"].as_u64().ok_or("expired")?);
            issued=Some(b.issue(b.store().snapshot()?.revision(),owner,command.attempt,
                command.nonce.ok_or("missing_nonce")?,i64::try_from(expires).map_err(err)?,None,host)?.record().clone());
        }
        if command.action=="cancel"{
            host.authorize_control(op.plan(),Control::Cancel)?;
            b.cancel(b.store().snapshot()?.revision(),owner,host)?;
        }
        let permit=issued.as_ref().or_else(||op.attempts().last().map(|a|a.permit()));
        let Some(permit)=permit else {
            // Broker absence alone is not physical absence. A cancelled no-T1
            // reservation settles only after the original helper durably fences
            // all future dispatch for this exact plan/owner.
            let current=b.store().snapshot()?;
            let current=current.operation(owner)?;
            if current.cancel_requested() && !current.terminal() {
                self.settle_prestart(b,owner,command.request_id,&raw_digest(b"cancelled_before_start"),host).await?;
            } else if !current.terminal() && ["status","collect"].contains(&command.action) {
                // Recover a fence whose acknowledgement or broker settlement was
                // lost. Missing helper rows are still not an absence proof.
                let response=self.call(&op,"status_prestart",command.request_id,None).await?;
                if response["stage"]!="absent" {
                    self.settle_prestart_evidence(b,owner,&response["evidence"],host)?;
                }
            }
            if command.action=="collect" {b.record_prestart_collection(owner,host)?;}
            return Ok(json!({"physical":null,"broker":projection(&b.status(owner,host)?)}));
        };
        need(permit.value()["attempt_id"]==command.attempt,"binding_mismatch")?;
        let response=self.call(&op,command.action,command.request_id,Some(permit)).await?;
        let evidence=&response["evidence"];
        need(evidence["schema"]=="climax.admin-evidence/1" && evidence["terminal"]==false
            && evidence["owner"]==p["owner"] && evidence["attempt_id"]==permit.value()["attempt_id"]
            && evidence["plan_digest"]==op.plan().digest()
            && evidence["request_digest"]==raw_digest(authorization(op.plan(),permit)?.original_bytes()), "admin_evidence_binding")?;
        bind_evidence(op.plan(),permit,evidence)?;
        if !evidence["receipt"].is_null(){verify_output(evidence,op.plan().value())?;}
        Self::observe(b,owner,evidence,host)?;
        let physical=if evidence["receipt"].is_null(){Value::Null}else{project(&command,op.plan(),permit,evidence)?};
        if command.action=="collect" && !physical.is_null() {
            b.record_collection(owner,&json!(command.attempt),&physical["response"]["output"],&evidence["receipt"],&evidence["floor"],host)?;
        } else {b.store_mut().retire_completion(owner)?;}
        Ok(json!({"physical":physical,"broker":projection(&b.status(owner,host)?),
            "floor":evidence["floor"],"helper_evidence":evidence}))
    }
    async fn settle_prestart<S:DomainStore,H:HostAuthority>(&mut self,b:&mut Broker<S>,owner:&Value,
        request_id:&str,reason:&str,host:&H)->Result<()> {
        let op=b.store().snapshot()?.operation(owner)?.clone();
        need(op.attempts().is_empty() && !op.terminal(),"outcome_unknown")?;
        host.authorize_control(op.plan(),Control::Reconcile)?;
        let response=self.call_with_detail(&op,"fence_prestart",request_id,None,
            Some(json!({"reason_digest":reason}))).await?;
        self.settle_prestart_evidence(b,owner,&response["evidence"],host)
    }
    fn settle_capacity_refusal<S:DomainStore,H:HostAuthority>(&self,b:&mut Broker<S>,owner:&Value,
        refusal:CapacityRefusal,host:&H)->Result<()> {
        let current=b.store().snapshot()?;
        let op=current.operation(owner)?;
        need(op.attempts().is_empty() && !op.terminal() && !op.cancel_requested(),"outcome_unknown")?;
        let witness=Prestart{facts:&refusal.facts,reason:&refusal.reason,disposition:"preparation_failed"};
        let verified=Verified{host,consumption:None,receipt:None,prestart:Some(witness)};
        // Only this guarded broker transaction proves no T1. The helper's
        // capacity response is not a durable dispatch_fenced/cancellation fact.
        b.prestart(current.revision(),owner,"preparation_failed",&refusal.reason,refusal.facts.clone(),&verified)?;
        Ok(())
    }
    fn settle_prestart_evidence<S:DomainStore,H:HostAuthority>(&self,b:&mut Broker<S>,owner:&Value,
        evidence:&Value,host:&H)->Result<()> {
        let op=b.store().snapshot()?.operation(owner)?.clone();
        need(op.attempts().is_empty() && !op.terminal(),"outcome_unknown")?;
        let (facts,reason)=prestart_facts(op.plan().value(),op.t0().value(),evidence,op.cancel_requested())?;
        let disposition=if op.cancel_requested(){"cancelled_before_start"}else{"preparation_failed"};
        let witness=Prestart{facts:&facts,reason:&reason,disposition};
        let verified=Verified{host,consumption:None,receipt:None,prestart:Some(witness)};
        // The broker rechecks no-T1 and cancel disposition in its durable
        // transaction; the helper fence alone never creates consumption or T2.
        b.prestart(b.store().snapshot()?.revision(),owner,disposition,&reason,facts.clone(),&verified)?;
        Ok(())
    }
    fn observe<S:DomainStore,H:HostAuthority>(b:&mut Broker<S>,owner:&Value,e:&Value,host:&H)->Result<()> {
        let consumption=if e["consumption"].is_null(){None}else{Some(climax_contracts::wire::record(e["consumption"].clone(),"consumption")?)};
        let receipt=if e["receipt"].is_null(){None}else{Some(climax_contracts::wire::record(e["receipt"].clone(),"receipt")?)};
        let verified=Verified{host,consumption:consumption.as_ref(),receipt:receipt.as_ref(),prestart:None};
        let current=b.store().snapshot()?;let attempt=current.operation(owner)?.attempts().last().ok_or("invalid_transition")?;
        if let Some(c)=&consumption && attempt.consumption()!=Some(c){
            b.observe_consumption(current.revision(),owner,c.clone(),&verified)?;
        }
        if let Some(r)=&receipt{
            let state=b.store().snapshot()?;let current=state.operation(owner)?;
            if current.attempts().last().and_then(|a|a.receipt())!=Some(r){
                // Once terminal, a different response is a conflict, not a new
                // settlement or license to overwrite prior physical truth.
                need(!current.terminal(),"admin_terminal_conflict")?;
                b.settle(state.revision(),owner,r.clone(),&verified)?;
            }
        }
        Ok(())
    }
    pub async fn authorized<S:DomainStore,H:HostAuthority>(&mut self,b:&mut Broker<S>,request:&n::Record,
        mut authorization:Value,host:&H)->Result<Value>{
        let q=request.value();let state=b.store().snapshot()?;let op=state.operation(&q["owner"])?;
        let attempt=op.attempts().last().map(|a|a.permit().value()["attempt_id"].as_str().unwrap().to_owned())
            .unwrap_or_else(||"admin-prestart".to_owned());
        let physical=self.control(b,&q["owner"],Command{action:q["action"].as_str().ok_or("schema_invalid")?,
            attempt:&attempt,request_id:q["request_id"].as_str().ok_or("schema_invalid")?,nonce:None,actor:None,
            cursor:q["cursor"].as_u64().ok_or("schema_invalid")?,stdin:&[],pretty:false},host).await?;
        let state=b.store().snapshot()?;let current=state.operation(&q["owner"])?;
        if q["action"]=="status" {
            // Keep the established public status shape after reconciling the
            // helper's latest physical snapshot under this same authorization.
            authorization["outcome"]=json!(current.outcome());
            authorization["terminal"]=json!(current.terminal());
            authorization["cancel_requested"]=json!(current.cancel_requested());
            return Ok(authorization);
        }
        if q["action"]=="collect" {
            authorization["receipt"]=json!(current.attempts().last().and_then(|a|a.receipt()).map(Record::value));
            authorization["settlement"]=json!(current.settlement().map(Record::value));
        }
        let physical = if q["action"] == "collect" {
            crate::local::collected_projection(physical)
        } else { physical };
        Ok(json!({"authorization":authorization,"physical":physical}))
    }
    pub(crate) async fn fence_abandoned_slice<S: DomainStore, H: HostAuthority>(
        &mut self, b: &mut Broker<S>, host: &H,
    ) -> Result<Vec<Value>> {
        let state = b.store().snapshot()?;
        let mut owners: Vec<_> = state.operations().values().filter(|op| {
            let plan = op.plan().value();
            op.attempts().is_empty() && !op.terminal() && !op.cancel_requested()
                && self.deployment.owns_physical_plan(plan)
        }).map(|op| op.plan().value()["owner"].clone()).collect();
        crate::local::revocation_slice(&mut owners, &mut self.prestart_cursor, 1);
        let Some(owner) = owners.first() else { return Ok(vec![]); };
        let request = format!("admin-fence-{}", raw_digest(&canonical(owner)?));
        let reason = raw_digest(b"original driver absent before permit");
        let result = self.settle_prestart(b, owner, &request, &reason, host).await;
        Ok(vec![match result {
            Ok(()) => json!({"owner":owner,"dispatch":"settled_prestart"}),
            Err(error) => json!({"owner":owner,"dispatch":"pending","error":error}),
        }])
    }

    pub async fn dispatch_revocations<S:DomainStore,H:HostAuthority>(&mut self,b:&mut Broker<S>,host:&H,budget:usize)->Result<Vec<Value>>{
        let mut pending=b.store().snapshot()?.operations().values().filter(|op|op.cancel_requested()&&!op.terminal()
            && super::same_physical_owner(&op.plan().value()["components"]["helper"],&self.deployment.policy()["installation"]["helper"]))
            .map(|op|(op.plan().value()["owner"].clone(),op.attempts().last()
                .map(|a|a.permit().value()["attempt_id"].as_str().unwrap().to_owned()))).collect::<Vec<_>>();
        crate::local::revocation_slice(&mut pending,&mut self.revocation_cursor,budget);
        let mut results=Vec::new();
        for (owner,attempt) in pending{
            let attempt=attempt.unwrap_or_else(||"admin-prestart".to_owned());
            let id=format!("admin-revoke-{}",raw_digest(&canonical(&owner)?));
            let result=self.control(b,&owner,Command{action:"cancel",attempt:&attempt,request_id:&id,
                nonce:None,actor:None,cursor:0,stdin:&[],pretty:false},host).await;
            results.push(match result{Ok(v)=>v,Err(e)=>json!({"owner":owner,"pending":true,"error":e})});
        }Ok(results)
    }
}
/// Only a reply from the fixed authenticated helper transport reaches this
/// boundary. The tag is retained for audit; the broker does not own the root key.
struct CapacityRefusal { facts:Value, reason:String }
fn capacity_refusal(plan:&Value,t0:&Value,attempt:&str,nonce:&str,e:&Value)->Result<Option<CapacityRefusal>> {
    keys(e,&["schema","capability","owner","plan_digest","plan_bytes_digest","t0_bytes_digest",
        "attempt_id","nonce","status","floor","terminal"])?;
    need(e["schema"]=="climax.admin-reservation/1"
        && e["capability"]==climax_helper::admin::RESERVATION_CAPABILITY
        && e["owner"]==plan["owner"] && e["plan_digest"]==n::digest_v2("plan",plan)?
        && e["plan_bytes_digest"]==raw_digest(&canonical(plan)?)
        && e["t0_bytes_digest"]==raw_digest(&canonical(t0)?)
        && e["attempt_id"]==attempt && e["nonce"]==nonce && e["terminal"]==false,
        "admin_reservation_binding")?;
    let floor=climax_helper::admin::Floor::decode(&e["floor"]).map_err(err)?;
    if e["status"]=="reserved" { need(floor.sequence>0,"admin_reservation_binding")?; return Ok(None); }
    need(e["status"]=="refused","admin_reservation_binding")?;
    let reason=raw_digest(b"admin_logical_capacity");
    let proof=json!({"schema":"climax.broker-no-t1/1","owner":plan["owner"],
        "t0_bytes_digest":e["t0_bytes_digest"],"refusal_digest":raw_digest(&canonical(e)?)});
    Ok(Some(CapacityRefusal{facts:json!({"start":"not_started","exit":"not_applicable","output":"proven",
        "truncated":false,"cleanup":"proven","residue":"none","publication":"not_applicable",
        "semantic":"not_required","cancel":"none","absence_proof":raw_digest(&canonical(&proof)?),
        "transfer_receipt":null,"command_exit_codes":[]}),reason}))
}
fn prestart_facts(plan:&Value,t0:&Value,e:&Value,cancelled:bool)->Result<(Value,String)> {
    keys(e,&["schema","owner","plan_digest","t0_sequence","fence","fence_hex","fence_tag_hex","floor","terminal"])?;
    let plan_digest=n::digest_v2("plan",plan)?;
    need(e["schema"]=="climax.admin-prestart-evidence/1" && e["owner"]==plan["owner"]
        && e["plan_digest"]==plan_digest && e["t0_sequence"]==t0["sequence"]
        && e["terminal"]==false,"admin_prestart_binding")?;
    let fence=&e["fence"];
    keys(fence,&["schema","request","writer","owner","plan_digest","t0_sequence","sequence","observed_ms",
        "no_consumption","dispatch_fenced","cleanup","residue"])?;
    keys(&fence["request"],&["plan_bytes_digest","t0_bytes_digest","reason_digest"])?;
    need(fence["schema"]=="climax.admin-prestart-fence/1" && fence["owner"]==plan["owner"]
        && fence["writer"]==plan["components"]["helper"] && fence["plan_digest"]==plan_digest
        && fence["t0_sequence"]==t0["sequence"] && fence["request"]["plan_bytes_digest"]==raw_digest(&canonical(plan)?)
        && fence["request"]["t0_bytes_digest"]==raw_digest(&canonical(t0)?)
        && fence["no_consumption"]==true && fence["dispatch_fenced"]==true
        && fence["cleanup"]=="proven" && fence["residue"]=="none"
        && fence["observed_ms"].as_u64().is_some(),"admin_prestart_binding")?;
    let sequence=fence["sequence"].as_u64().ok_or("admin_floor")?;
    let floor=climax_helper::admin::Floor::decode(&e["floor"]).map_err(err)?;
    need(sequence>0 && floor.sequence>=sequence,"admin_floor")?;
    need(unhex(e["fence_hex"].as_str().ok_or("admin_prestart_binding")?)?==canonical(fence)?,"admin_prestart_binding")?;
    climax_contracts::schema::validate(&e["fence_tag_hex"],"digest")?;
    let reason=fence["request"]["reason_digest"].as_str().ok_or("admin_prestart_binding")?.to_owned();
    climax_contracts::schema::validate(&json!(reason),"digest")?;
    // The /1 helper replays its first immutable fence after a lost reply.
    // A later cancel intent cannot change the reason authenticated by that fence.
    need(cancelled == (reason == raw_digest(b"cancelled_before_start")),
        "admin_prestart_disposition_unproven")?;
    let facts=json!({"start":"not_started","exit":"not_applicable","output":"proven","truncated":false,
        "cleanup":"proven","residue":"none","publication":"not_applicable","semantic":"not_required",
        "cancel":if cancelled{"confirmed"}else{"none"},"absence_proof":raw_digest(&canonical(fence)?),
        "transfer_receipt":null,"command_exit_codes":[]});
    Ok((facts,reason))
}
fn verify_output(e:&Value,plan:&Value)->Result<()> {
    for stream in ["stdout","stderr"]{
        let raw=unhex(e[format!("{stream}_hex")].as_str().ok_or("admin_output")?)?;
        let r=&e["receipt"][stream];
        need(raw.len() as u64<=plan["bounds"]["limits"][format!("{stream}_bytes")].as_u64().ok_or("schema_invalid")?
            && r["retained_bytes"]==raw.len() && r["digest"]==raw_digest(&raw),"admin_output_binding")?;
    }
    let exit=&e["receipt"]["facts"]["exit"];
    need(match exit.as_str(){Some("zero")=>e["exit_code"]==0,Some("nonzero")=>e["exit_code"].as_i64().is_some_and(|n|n>0),
        Some("unknown"|"signal"|"not_applicable")=>e["exit_code"].is_null(),_=>false},"admin_exit_binding")?;
    let codes=e["receipt"]["facts"]["command_exit_codes"].as_array().ok_or("admin_exit_binding")?;
    let commands=plan["invocation"]["commands"].as_array().ok_or("schema_invalid")?.len();
    need(codes.len()<=commands,"admin_exit_binding")?;
    if exit=="zero" {need(codes.len()==commands && codes.iter().all(|v|*v==0),"admin_exit_binding")?;}
    if exit=="nonzero" {need(codes.iter().find(|v|v.as_i64().is_some_and(|n|n>0))==Some(&e["exit_code"]),"admin_exit_binding")?;}
    if exit=="not_applicable" {need(codes.is_empty(),"admin_exit_binding")?;}
    need(e["stdout_eof"].is_boolean() && e["stderr_eof"].is_boolean()
        && (e["stdout_eof"]==true&&e["stderr_eof"]==true)==(e["receipt"]["facts"]["output"]=="proven"),"admin_eof_binding")
}
fn output_batch(cursor:u64,e:&Value)->Result<Value>{
    need(cursor<=1,"admin_output_cursor")?;
    need(e["stdout_eof"]==true && e["stderr_eof"]==true,"outcome_unknown")?;
    let stdout=if cursor==0{e["stdout_hex"].clone()}else{json!("")};
    let stderr=if cursor==0{e["stderr_hex"].clone()}else{json!("")};
    let nonempty=stdout!=""||stderr!="";
    Ok(json!({"cursor":cursor,"next_cursor":cursor+u64::from(nonempty),
        "stdout_hex":stdout,"stderr_hex":stderr,"eof":true}))
}
fn project(command:&Command<'_>,plan:&ResolvedPlan,permit:&Record,e:&Value)->Result<Value>{
    let p=plan.value();let receipt=&e["receipt"];
    // Cumulative helper output is exposed only once complete, with the same
    // stable cursor on repeated polls. No mutable concatenation can duplicate
    // stderr as stdout grows. Running polls expose no EOF/success claim.
    let output=if command.action=="collect"{Some(output_batch(command.cursor,e)?)}else{None};
    let state=match e["state"].as_str(){Some("exited")=>"exited",Some("running")=>"running",_=>"possible_start"};
    let response=json!({"schema":"climax.supervisor-response/2","action":command.action,"request_id":command.request_id,
        "owner":p["owner"],"attempt_id":permit.value()["attempt_id"],"plan_digest":plan.digest(),"cursor":command.cursor,
        "sequence":receipt["sequence"],"writer":p["components"]["helper"],"state":state,
        "disposition":match command.action{"start"=>"start_observed","collect"=>"collected","cancel"=>"cancel_requested",_=>"status"},
        "evidence_digest":raw_digest(&canonical(e)?),"receipt_digest":digest("receipt",receipt)?,
        "output":output,"output_digest":output.as_ref().map(|v|digest("output",v)).transpose()?,"terminal":false});
    n::validate(&response,"supervisor-response")?;
    Ok(json!({"response":response,"receipt":receipt,"consumption":e["consumption"]}))
}
struct Prestart<'a>{facts:&'a Value,reason:&'a str,disposition:&'a str}
struct Verified<'a,H>{host:&'a H,consumption:Option<&'a Record>,receipt:Option<&'a Record>,prestart:Option<Prestart<'a>>}
impl<H:HostAuthority> HostAuthority for Verified<'_,H>{
    fn authenticate_retry(&self,r:&Record,b:&[u8])->climax_contracts::Result<()>{self.host.authenticate_retry(r,b)}
    fn resolve(&self,r:&Record)->climax_contracts::Result<Resolution>{self.host.resolve(r)}
    fn current(&self,p:&ResolvedPlan,l:&Value,s:CheckStage)->climax_contracts::Result<CurrentFacts>{self.host.current(p,l,s)}
    fn authorize_control(&self,p:&ResolvedPlan,c:Control)->climax_contracts::Result<()>{self.host.authorize_control(p,c)}
    fn verify_evidence(&self,p:&ResolvedPlan,e:&Record)->climax_contracts::Result<()>{
        if let Some(witness)=&self.prestart {
            let v=e.value();
            return decisions::require(e.definition()=="prestart-evidence"
                && v["owner"]==p.value()["owner"] && v["plan_digest"]==p.digest()
                && v["writer"]==p.value()["components"]["broker"]
                && v["facts"]==*witness.facts && v["reason_digest"]==witness.reason
                && v["disposition"]==witness.disposition && v["no_t1_issued"]==true
                && v["dispatch_absent"]==true,"authority_denied");
        }
        decisions::require((self.consumption==Some(e)||self.receipt==Some(e))&&e.value()["owner"]==p.value()["owner"],"authority_denied")
    }
    fn compare_legacy(&self,c:&Record,b:&[u8])->climax_contracts::Result<bool>{self.host.compare_legacy(c,b)}
    fn verify_absence(&self,_:&ResolvedPlan,_:&RecoveryProof)->climax_contracts::Result<()>{Err("outcome_unknown")}
    fn authorize_retry_actor(&self,p:&ResolvedPlan,a:&str)->climax_contracts::Result<()>{self.host.authorize_retry_actor(p,a)}
}

#[cfg(test)]
mod tests {
    use super::*;
    fn reservation_fixture()->(Value,Value,Value) {
        let (p,z,_)=prestart_fixture();
        let e=json!({"schema":"climax.admin-reservation/1","capability":climax_helper::admin::RESERVATION_CAPABILITY,
            "owner":p["owner"],"plan_digest":n::digest_v2("plan",&p).unwrap(),
            "plan_bytes_digest":raw_digest(&canonical(&p).unwrap()),"t0_bytes_digest":raw_digest(&canonical(&z).unwrap()),
            "attempt_id":"reserved-attempt","nonce":"reserved-nonce","status":"reserved",
            "floor":{"sequence":1,"digest":"a".repeat(64)},"terminal":false});
        (p,z,e)
    }
    #[test]
    fn reservation_ack_is_exact_and_refusal_has_no_cancellation_or_helper_fence_claim() {
        let (p,z,mut e)=reservation_fixture();
        assert!(capacity_refusal(&p,&z,"reserved-attempt","reserved-nonce",&e).unwrap().is_none());
        for (field,value) in [("capability",json!("broker.history/1")),("nonce",json!("foreign")),
            ("attempt_id",json!("foreign")),("plan_bytes_digest",json!("b".repeat(64))),
            ("t0_bytes_digest",json!("b".repeat(64))),("owner",Value::Null),("terminal",json!(true)),
            ("status",json!("prepared")),("floor",json!({"sequence":0,"digest":"a".repeat(64)}))] {
            let mut wrong=e.clone();wrong[field]=value;
            assert!(capacity_refusal(&p,&z,"reserved-attempt","reserved-nonce",&wrong).is_err(),"{field}");
        }
        e["status"]=json!("refused");
        let refusal=capacity_refusal(&p,&z,"reserved-attempt","reserved-nonce",&e).unwrap().unwrap();
        assert_eq!(refusal.facts["start"],"not_started");assert_eq!(refusal.facts["cancel"],"none");
        assert!(refusal.facts.get("dispatch_fenced").is_none());assert!(e.get("dispatch_fenced").is_none());
        climax_contracts::schema::validate(&refusal.facts,"facts").unwrap();
        assert!(capacity_refusal(&p,&z,"reserved-attempt","reserved-nonce",&Value::Null).is_err());
    }
    fn prestart_fixture()->(Value,Value,Value) {
        let corpus:Value=serde_json::from_slice(include_bytes!("../../../tests/conformance/climax/v2/corpus.json")).unwrap();
        let mut plan=corpus["fixtures"]["plan"].clone();
        plan["components"]["helper"]=plan["components"]["supervisor"].clone();
        let digest=n::digest_v2("plan",&plan).unwrap();
        let mut t0=corpus["fixtures"]["t0"].clone();t0["plan_digest"]=json!(digest);
        let fence=json!({"schema":"climax.admin-prestart-fence/1",
            "request":{"plan_bytes_digest":raw_digest(&canonical(&plan).unwrap()),"t0_bytes_digest":raw_digest(&canonical(&t0).unwrap()),
                "reason_digest":raw_digest(b"prepare failure")},
            "writer":plan["components"]["helper"],"owner":plan["owner"],"plan_digest":digest,
            "t0_sequence":t0["sequence"],"sequence":1,"observed_ms":1000,
            "no_consumption":true,"dispatch_fenced":true,"cleanup":"proven","residue":"none"});
        // Binding-only fixture: the actual authenticated durable fence and MAC
        // are exercised by the helper's prestart store regression suite.
        let evidence=json!({"schema":"climax.admin-prestart-evidence/1","owner":plan["owner"],
            "plan_digest":digest,"t0_sequence":t0["sequence"],"fence":fence,
            "fence_hex":hex(&canonical(&fence).unwrap()),"fence_tag_hex":"a".repeat(64),
            "floor":{"sequence":1,"digest":"b".repeat(64)},"terminal":false});
        (plan,t0,evidence)
    }
    #[test]
    fn administrative_prestart_facts_preserve_absence_without_consumption() {
        let (plan,t0,evidence)=prestart_fixture();
        let (failed,reason)=prestart_facts(&plan,&t0,&evidence,false).unwrap();
        assert_eq!(prestart_facts(&plan,&t0,&evidence,true).unwrap_err(),
            "admin_prestart_disposition_unproven");
        let mut cancel_evidence=evidence.clone();
        cancel_evidence["fence"]["request"]["reason_digest"]=json!(raw_digest(b"cancelled_before_start"));
        cancel_evidence["fence_hex"]=json!(climax_contracts::canonical::hex(&canonical(&cancel_evidence["fence"]).unwrap()));
        assert!(prestart_facts(&plan,&t0,&cancel_evidence,false).is_err());
        let (cancelled,cancel_reason)=prestart_facts(&plan,&t0,&cancel_evidence,true).unwrap();
        assert_ne!(reason,cancel_reason);assert_eq!(failed["start"],"not_started");
        assert_eq!(failed["cancel"],"none");assert_eq!(cancelled["cancel"],"confirmed");
        assert_ne!(failed["absence_proof"],cancelled["absence_proof"]);
        assert_eq!(failed["command_exit_codes"],json!([]));
        climax_contracts::schema::validate(&failed,"facts").unwrap();
        climax_contracts::schema::validate(&cancelled,"facts").unwrap();
        assert_eq!(decisions::settlement(&failed,&json!([]),Some("preparation_failed")).unwrap(),"failure");
        assert_eq!(decisions::settlement(&cancelled,&json!([]),Some("cancelled_before_start")).unwrap(),"cancelled_not_started");
    }
    #[test]
    fn administrative_prestart_rejects_foreign_changed_unclean_or_consumed_proof() {
        let (plan,t0,evidence)=prestart_fixture();
        for (field,value) in [("owner",json!(null)),("plan_digest",json!("b".repeat(64))),
            ("t0_sequence",json!(0)),("terminal",json!(true)),("fence_hex",json!("00")),
            ("fence_tag_hex",json!("not-a-digest"))] {
            let mut changed=evidence.clone();changed[field]=value;
            assert!(prestart_facts(&plan,&t0,&changed,false).is_err(),"{field}");
        }
        for (field,value) in [("writer",Value::Null),("no_consumption",json!(false)),
            ("dispatch_fenced",json!(false)),("cleanup",json!("unknown")),("residue",json!("present")),
            ("sequence",json!(2))] {
            let mut changed=evidence.clone();changed["fence"][field]=value;
            changed["fence_hex"]=json!(hex(&canonical(&changed["fence"]).unwrap()));
            assert!(prestart_facts(&plan,&t0,&changed,false).is_err(),"{field}");
        }
        for field in ["plan_bytes_digest","t0_bytes_digest","reason_digest"] {
            let mut changed=evidence.clone();changed["fence"]["request"][field]=json!("00");
            changed["fence_hex"]=json!(hex(&canonical(&changed["fence"]).unwrap()));
            assert!(prestart_facts(&plan,&t0,&changed,false).is_err(),"{field}");
        }
        let mut fabricated=evidence;fabricated["consumption"]=json!({});
        assert!(prestart_facts(&plan,&t0,&fabricated,false).is_err());
    }
    fn output_fixture()->(Value,Value){
        (json!({"bounds":{"limits":{"stdout_bytes":32,"stderr_bytes":32}},"invocation":{"commands":[{}]}}),
        json!({"stdout_hex":hex(b"out\n"),"stderr_hex":hex(b"error\n"),"stdout_eof":true,"stderr_eof":true,"exit_code":17,
            "receipt":{"stdout":{"retained_bytes":4,"digest":raw_digest(b"out\n")},
                "stderr":{"retained_bytes":6,"digest":raw_digest(b"error\n")},
                "facts":{"exit":"nonzero","output":"proven","command_exit_codes":[17]}}}))
    }
    #[test]
    fn administrative_output_keeps_both_streams_numeric_exit_and_eof_bound(){
        let (plan,e)=output_fixture();assert!(verify_output(&e,&plan).is_ok());
        for (field,value) in [("stdout_hex",json!(hex(b"changed"))),("exit_code",json!(0)),("stderr_eof",json!(false))]{
            let mut changed=e.clone();changed[field]=value;assert!(verify_output(&changed,&plan).is_err());
        }
        let mut changed=e.clone();changed["receipt"]["facts"]["command_exit_codes"]=json!([18]);
        assert!(verify_output(&changed,&plan).is_err());
        let mut exceeded=plan.clone();exceeded["bounds"]["limits"]["stderr_bytes"]=json!(5);
        assert!(verify_output(&e,&exceeded).is_err());
    }
    #[test]
    fn administrative_collect_is_replay_stable_and_never_invents_eof(){
        let (_,e)=output_fixture();let first=output_batch(0,&e).unwrap();
        assert_eq!(first,output_batch(0,&e).unwrap());
        assert_eq!(first["next_cursor"],1);assert_eq!(first["stdout_hex"],e["stdout_hex"]);
        assert_eq!(first["stderr_hex"],e["stderr_hex"]);assert_eq!(first["eof"],true);
        let end=output_batch(1,&e).unwrap();assert_eq!(end["next_cursor"],1);
        assert_eq!(end["stdout_hex"],"");assert_eq!(end["stderr_hex"],"");
        assert!(output_batch(2,&e).is_err());
        let mut running=e;running["stderr_eof"]=json!(false);assert!(output_batch(0,&running).is_err());
    }
}
