//! Exact installed physical-owner selection. Ordinary supervisor behavior stays
//! unchanged; a helper plan never falls back to that supervisor or a shell.
use crate::{admin, admin_transport::{Deployment,PolicySource}, broker::Broker,
    local::{Command,LocalSupervisor},plan::HostAuthority,store::DomainStore};
use climax_contracts::{native as n, authorization::Time};
use climax_ipc::Result;
use serde_json::Value;

// A single scheduling budget for cooperative, repeatable maintenance.
// Timing out drops only a background observation. The protected owner or
// revocation stays pending until its ordinary durable completion check.
pub(crate) async fn maintenance_slice<T>(work: impl std::future::Future<Output=T>)->Option<T> {
    tokio::time::timeout(std::time::Duration::from_millis(250),work).await.ok()
}

// A synchronous storage helper can outlive the operator RPC. Only the
// observation runs off-thread. The original writer never loses its lease,
// and the physical notification still requires a committed cancellation.
fn observe_commit<T>(delay: std::time::Duration, progress: impl FnOnce()+Send,
                     write: impl FnOnce(&mut dyn FnMut()) -> T) -> T {
    use std::sync::mpsc::{channel,RecvTimeoutError};
    std::thread::scope(|scope| {
        let mut observer=Some(progress);
        let mut finished=None;
        let result=write(&mut || {
            let Some(report)=observer.take() else {return};
            let (tx,rx)=channel::<()>();
            // Failure to allocate an observer cannot cancel or repeat a write.
            if std::thread::Builder::new().spawn_scoped(scope,move || {
                if let Err(RecvTimeoutError::Timeout)=rx.recv_timeout(delay) {report()}
            }).is_ok() {finished=Some(tx);}
        });
        drop(finished);
        result
    })
}

#[cfg(test)]
#[test]
fn pending_observation_requires_authorization_and_never_replays_a_stalled_write() {
    use std::time::Duration;
    let short=Duration::from_millis(20);
    let never=|| panic!("early or unauthorized progress");
    assert_eq!(observe_commit(short,never,|_| Err::<(),_>("denied")),Err("denied"));
    observe_commit(Duration::from_secs(5),never,|arm| arm());
    let (tx,rx)=std::sync::mpsc::channel();
    let mut writes=0;
    let result=observe_commit(short,move || tx.send(()).unwrap(),|arm| {
        writes+=1;
        arm();
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
        Err::<(),_>("capacity_commit_uncertain")
    });
    assert_eq!(writes,1);
    assert_eq!(result,Err("capacity_commit_uncertain"));
}

pub struct PhysicalClient { ordinary:LocalSupervisor, administrative:Option<admin::Client> }
impl PhysicalClient {
    pub(super) fn observe_queued_cancel(&mut self, signal: Option<std::sync::Arc<tokio::sync::Notify>>) {
        self.ordinary.queued_cancel = signal;
    }
    pub(super) fn discard_waiting_prepare(&mut self) {
        self.ordinary.waiting_prepare = None;
    }
    pub fn new(ordinary:LocalSupervisor,administrative:Option<Deployment>,policy:PolicySource)->Self{
        Self{ordinary,administrative:administrative.map(|d|admin::Client::new(d,policy))}
    }
    pub(crate) fn physically_quiescent(&self,snapshot:&crate::store::DomainState)->Result<bool> {
        Ok(snapshot.physically_quiescent()
            && self.administrative.as_ref().map_or(Ok(true),admin::Client::quiescent)?)
    }
    pub(crate) async fn helper_retention_ready(&mut self)->Result<bool> {
        match &mut self.administrative {
            Some(client)=>client.retention_ready().await,
            None=>Ok(true),
        }
    }
    pub(crate) fn fence_administrative(&self)->Result<()> {
        self.administrative.as_ref().map_or(Ok(()),admin::Client::fence)
    }
    pub(crate) fn release_administrative(&self)->Result<()> {
        self.administrative.as_ref().map_or(Ok(()),admin::Client::release)
    }
    pub(crate) fn stop_administrative_after_fence(&self)->Result<()> {
        self.administrative.as_ref().map_or(Ok(()),admin::Client::stop_after_fence)
    }
    fn administrative<S:DomainStore>(b:&Broker<S>,owner:&Value)->Result<bool>{
        Ok(!b.store().snapshot()?.operation(owner)?.plan().value()["components"]["helper"].is_null())
    }
    pub(crate) async fn result_bytes(&mut self,op:&crate::store::Operation)->Result<(usize,Value)> {
        let plan=op.plan().value();
        if plan["components"]["helper"].is_null() {
            return tokio::time::timeout(std::time::Duration::from_millis(250),
                self.ordinary.result_bytes(&plan["owner"])).await.map_err(|_|"retention_timeout")?;
        }
        self.administrative.as_mut().ok_or("admin_not_configured")?.result_bytes(op).await
    }
    pub(crate) async fn retained_output(&mut self,op:&crate::store::Operation)->Result<Vec<Value>> {
        let Some(attempt)=op.attempts().last() else {
            if op.prestart().is_some_and(|proof|proof.value()["facts"]["output"]=="proven") {
                return Ok(vec![serde_json::json!({"cursor":0,"next_cursor":0,"stdout_hex":"","stderr_hex":"","eof":true})]);
            }
            return Ok(Vec::new());
        };
        let plan=op.plan().value();
        if plan["components"]["helper"].is_null() {
            let id=climax_ipc::text(&attempt.permit().value()["attempt_id"])?;
            return tokio::time::timeout(std::time::Duration::from_millis(250),
                self.ordinary.retained_output(&plan["owner"],id)).await.map_err(|_|"retention_timeout")?;
        }
        self.administrative.as_mut().ok_or("admin_not_configured")?.retained_output(op).await
    }
    pub(crate) async fn retire_completed(&mut self,op:&crate::store::Operation)->Result<Value>{
        let plan=op.plan().value();
        if plan["components"]["helper"].is_null() {
            return tokio::time::timeout(std::time::Duration::from_millis(250),
                self.ordinary.retire_completed(&plan["owner"])).await.map_err(|_|"retention_timeout")?;
        }
        self.administrative.as_mut().ok_or("admin_not_configured")?.retire_completed(op).await
    }
    pub async fn control<S:DomainStore,H:HostAuthority>(&mut self,b:&mut Broker<S>,owner:&Value,q:Command<'_>,h:&H)->Result<Value>{
        if Self::administrative(b,owner)?{self.administrative.as_mut().ok_or("admin_not_configured")?.control(b,owner,q,h).await}
        else{self.ordinary.control(b,owner,q,h).await}
    }
    // Once quiescence is established the immutable broker records alone
    // prove managed status. A status read must not reopen expired streams.
    fn broker_status(state:&crate::store::DomainState,q:&Value)->bool {
        q["action"]=="status" && state.operation(&q["owner"]).is_ok_and(|op|
            (state.home_pending(op) || n::home_release(q)) && op.result_disposable()
            && crate::native_inspection::settlement_verdict(op).is_ok_and(|v| v["state"]=="quiescent"))
    }
    pub async fn control_authorized_online<S:DomainStore,H:HostAuthority>(&mut self,b:&mut Broker<S>,q:&n::Record,
        evidence:&n::Record,time:Time,h:&H)->Result<Value>{
        let state=b.store().snapshot()?;
        let original=&q.value()["owner"];
        if Self::broker_status(&state,q.value()) || state.control_diagnostic(q.value()).is_some() {
            return Ok(b.control_online(state.revision(),q,evidence,time)?);
        }
        if Self::administrative(b,original)?{
            let authorization=b.control_online(b.store().snapshot()?.revision(),q,evidence,time)?;
            self.administrative.as_mut().ok_or("admin_not_configured")?.authorized(b,q,authorization,h).await
        }else{self.ordinary.control_authorized_online(b,q,evidence,time,h).await}
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn control_authorized_recovery_with_resolution<S:DomainStore,H:HostAuthority>(&mut self,b:&mut Broker<S>,q:&n::Record,
        evidence:&n::Record,publication:&climax_host_channel::online::Publication,lease:Option<&n::Record>,
        peer:&climax_host_channel::transport::AuthenticatedPeer,key:&climax_host_channel::SigningKey,time:Time,h:&H,
        resolution:Option<(&climax_host_channel::continuity::Query,&climax_host_channel::Signed)>)->Result<Value>{
        self.control_recovery_observed(b,q,evidence,publication,lease,peer,key,time,h,resolution,None::<fn()>).await
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn control_recovery_observed<S:DomainStore,H:HostAuthority>(&mut self,b:&mut Broker<S>,q:&n::Record,
        evidence:&n::Record,publication:&climax_host_channel::online::Publication,lease:Option<&n::Record>,
        peer:&climax_host_channel::transport::AuthenticatedPeer,key:&climax_host_channel::SigningKey,time:Time,h:&H,
        resolution:Option<(&climax_host_channel::continuity::Query,&climax_host_channel::Signed)>,
        progress:Option<impl FnOnce()+Send>)->Result<Value>{
        let state=b.store().snapshot()?;
        let original=&q.value()["owner"];
        if Self::broker_status(&state,q.value()) || state.control_diagnostic(q.value()).is_some() {
            return Ok(b.control_recovery_online_with_resolution(
                state.revision(),q,evidence,publication,lease,peer,key,time,resolution)?);
        }
        if Self::administrative(b,original)?{
            let authorization=b.control_recovery_online_with_resolution(b.store().snapshot()?.revision(),q,evidence,publication,lease,peer,key,time,resolution)?;
            self.administrative.as_mut().ok_or("admin_not_configured")?.authorized(b,q,authorization,h).await
        } else if let Some(progress)=progress {
            let authorized=observe_commit(std::time::Duration::from_millis(850),progress,|arm| {
                b.control_recovery_observed(state.revision(),q,evidence,publication,lease,peer,key,time,resolution,|plan| {
                    h.authorize_control(plan,crate::plan::Control::Cancel)?;
                    if plan.value()["components"]["pi"].is_null() { arm(); }
                    Ok(())
                })
            })?;
            self.ordinary.physical_authorized_control(b,q,authorized,h).await
        } else {
            self.ordinary.control_authorized_recovery_with_resolution(b,q,evidence,publication,lease,peer,key,time,h,resolution).await
        }
    }
    pub async fn dispatch_idle_slice<S:DomainStore,H:HostAuthority>(&mut self,b:&mut Broker<S>,h:&H,allow_prestart:bool)->Result<Vec<Value>>{
        let mut results=self.ordinary.dispatch_revocation_slice(b,h).await?;
        if let Some(admin)=&mut self.administrative{results.extend(admin.dispatch_revocations(b,h,1).await?);}
        if results.is_empty() && allow_prestart {
            results.extend(self.ordinary.fence_abandoned_slice(b,h).await?);
            if let Some(admin) = &mut self.administrative {
                results.extend(admin.fence_abandoned_slice(b,h).await?);
            }
        }
        Ok(results)
    }
}

/// Also used by the stopped-owner inspector. A crash/offline path must not
/// bypass the no-T1 reservation gate that the live safe-stop applies.
pub(crate) fn administrative_operations_settled(snapshot:&crate::store::DomainState)->bool {
    snapshot.operations().values().all(|op| administrative_operation_settled(
        &op.plan().value()["components"]["helper"],op.attempts().is_empty(),
        op.prestart().map(|record|record.value()),op.settlement().map(|record|record.value())))
}
fn administrative_operation_settled(helper:&Value,no_attempts:bool,prestart:Option<&Value>,settlement:Option<&Value>)->bool {
    if helper.is_null(){return true;}
    let clean=settlement.is_some_and(|s|s["terminal"]==true && s["outcome"]!="outcome_unknown"
        && s["facts"]["cleanup"]=="proven" && s["facts"]["residue"]=="none");
    clean && (!no_attempts || prestart.is_some_and(|p|p["no_t1_issued"]==true && p["dispatch_absent"]==true
        && ["preparation_failed","cancelled_before_start"].contains(&p["disposition"].as_str().unwrap_or(""))))
}

#[cfg(test)]
mod safe_update_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn administrative_no_t1_reserved_and_cancel_requested_are_not_quiescent() {
        let helper=json!({"ref":"installed-helper"});
        // Neither zero attempts nor cancel_requested is physical absence proof.
        assert!(!administrative_operation_settled(&helper,true,None,None));
        let mut settlement=json!({"terminal":false,"outcome":"outcome_unknown",
            "facts":{"cleanup":"proven","residue":"none"}});
        assert!(!administrative_operation_settled(&helper,true,None,Some(&settlement)));
        settlement["terminal"]=json!(true);settlement["outcome"]=json!("failure");
        assert!(!administrative_operation_settled(&helper,true,None,Some(&settlement)));
        for disposition in ["preparation_failed","cancelled_before_start"] {
            let prestart=json!({"no_t1_issued":true,"dispatch_absent":true,"disposition":disposition});
            assert!(administrative_operation_settled(&helper,true,Some(&prestart),Some(&settlement)));
            for field in ["no_t1_issued","dispatch_absent"] {
                let mut changed=prestart.clone();changed[field]=json!(false);
                assert!(!administrative_operation_settled(&helper,true,Some(&changed),Some(&settlement)));
            }
            for (field,value) in [("cleanup","unknown"),("residue","possible")] {
                let mut changed=settlement.clone();changed["facts"][field]=json!(value);
                assert!(!administrative_operation_settled(&helper,true,Some(&prestart),Some(&changed)));
            }
        }
        // The live ordinary workload belongs to the supervisor. Only the
        // offline store inspector also checks DomainState::update_quiescent.
        assert!(administrative_operation_settled(&Value::Null,true,None,None));
        assert!(administrative_operation_settled(&helper,false,None,Some(&settlement)));
        settlement["outcome"]=json!("outcome_unknown");
        assert!(!administrative_operation_settled(&helper,false,None,Some(&settlement)));
    }
}
