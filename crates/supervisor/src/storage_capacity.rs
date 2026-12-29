//! Native decisions for the existing supervisor journal. Caller input never
//! selects a reservation owner, write bound or protected-floor observation.
use super::*;
use climax_helper::capacity::{Client,PrepareError,Runtime};
use climax_contracts::schema::Record;

pub(crate) fn original(plan:&Record,t0:&Record)->Value {
    let p=plan.value();
    json!({"host":{"host_ref":p["identity"]["host_ref"],"host_generation":p["identity"]["host_generation"]},
        "broker":p["components"]["broker"],"operation_id":p["owner"]["operation_id"],
        "request_digest":p["request_fingerprint"],"retry_digest":t0.value()["retry_slot"],
        "route":"ordinary","generation":1,"native_owner":p["components"]["supervisor"]})
}
/// Bounds are facts from the fully replayed retained history, not the current
/// writer's admission limits. Older plans and short-read batches remain visible
/// so a new release cannot qualify them using its smaller future-write envelope.
/// A successful supervisor retrieval does not prove durable broker collection.
pub(crate) fn completion_bounds(state:&State)->Result<Value> {
    const ACTIONS:[&str;6]=["prepare","start","status","cancel","collect","destroy"];
    #[derive(Default)]
    struct Controls {
        all:[usize;6], successful:[usize;6],
        collected:std::collections::BTreeSet<u64>, eof:bool,
    }
    let mut controls=state.attempts.keys().map(|key|(key.as_str(),Controls::default()))
        .collect::<std::collections::BTreeMap<_,_>>();
    for (exchange_key,exchange) in &state.exchanges {
        let (key,_)=exchange_key.split_once(':').ok_or("completion_observation_inconclusive")?;
        let a=state.attempt(key)?;
        let observed=controls.get_mut(key).ok_or("completion_observation_inconclusive")?;
        let r=&exchange.response["response"];
        need(r["owner"]==a.plan.value()["owner"] && r["attempt_id"]==a.attempt_id,
            "completion_observation_inconclusive")?;
        let action=ACTIONS.iter().position(|action|r["action"]==*action)
            .ok_or("completion_observation_inconclusive")?;
        observed.all[action]+=1;
        if r["disposition"]=="rejected" {continue;}
        observed.successful[action]+=1;
        if ACTIONS[action]=="collect" {
            let cursor=r["cursor"].as_u64().ok_or("completion_observation_inconclusive")?;
            need(a.batch(cursor)?==r["output"],"completion_observation_inconclusive")?;
            if r["output"]["eof"]==true {observed.eof=true;}
            else {observed.collected.insert(cursor);}
        }
    }
    let mut attempts=vec![];
    for (key,a) in &state.attempts {
        let observed=&controls[key.as_str()];
        let count=|values:&[usize;6]|->Value {
            Value::Object(ACTIONS.iter().zip(values).map(|(key,count)|((*key).into(),json!(count))).collect())
        };
        let commands=a.plan.value()["invocation"]["commands"].as_array()
            .ok_or("completion_observation_inconclusive")?.len();
        let started=a.native.as_ref().map(|n|n.as_array().map(Vec::len)
            .ok_or("completion_observation_inconclusive")).transpose()?.unwrap_or(0);
        let facts=a.receipt.as_ref().map(|r|&r.value()["facts"]);
        attempts.push(json!({"original":original(&a.plan,&a.t0),"attempt_id":a.attempt_id,
            "commands":commands,"commands_started":started,"commands_completed":a.command_exits.len(),
            "retained_batches":a.batches.len(),
            "uncollected_batches":a.batches.len().checked_sub(observed.collected.len())
                .ok_or("completion_observation_inconclusive")?,"eof_collected":observed.eof,
            "stdout_retained_bytes":a.stdout.len(),"stderr_retained_bytes":a.stderr.len(),
            "stdout_limit_bytes":a.plan.value()["bounds"]["limits"]["stdout_bytes"],
            "stderr_limit_bytes":a.plan.value()["bounds"]["limits"]["stderr_bytes"],
            "state":a.state,"finished":a.finished(),"permit_issued":a.permit.is_some(),
            "permit_consumed":a.consumption.is_some(),"recovery_unknown":a.recovery_unknown,
            "cancel_requested":a.cancelled,"truncated":a.truncated,"receipt_present":a.receipt.is_some(),
            "output_proven":facts.is_some_and(|f|f["output"]=="proven"),
            "cleanup_proven":facts.is_some_and(|f|f["cleanup"]=="proven"),
            "residue_none":facts.is_some_and(|f|f["residue"]=="none"),
            "control_exchanges":count(&observed.all),"successful_controls":count(&observed.successful)}));
    }
    Ok(json!({"schema":"climax.supervisor-completion-bounds/1","attempts":attempts}))
}
pub(super) fn usage(state:&State,floor:&Floor,limits:&Value)->Result<Value> {
    Ok(json!({"used":{"events":state.journal.len(),"attempts":state.attempts.len(),"exchanges":state.exchanges.len()},
        "limits":limits,"floor_sha256":raw_digest(&canonical(&floor.value())?)}))
}
fn progresses(a:&crate::model::Attempt,b:&crate::model::Attempt)->bool {
    a.permit!=b.permit || a.consumption!=b.consumption || a.receipt!=b.receipt
        || a.state!=b.state || a.cancelled!=b.cancelled || a.batches!=b.batches
        || a.native!=b.native || a.command_exits!=b.command_exits
        || a.command_exit_codes!=b.command_exit_codes || a.recovery_unknown!=b.recovery_unknown
        || a.truncated!=b.truncated || a.stdout!=b.stdout || a.stderr!=b.stderr
}
fn charge(p:&PendingAppend<'_>)->Result<(&'static str,Value)> {
    let maintenance=||Ok(("maintenance",Value::Null));
    let e=p.event;
    if e["kind"]=="m06_fence" || e["kind"]=="principal_exclusion" {
        let q=&e["fence_request"];
        let plan=climax_contracts::wire::decode(&climax_contracts::canonical::unhex(crate::text(&q["plan_hex"]))?,"plan",true)?;
        let t0=climax_contracts::wire::decode(&climax_contracts::canonical::unhex(crate::text(&q["t0_hex"]))?,"t0",true)?;
        return Ok(("operation",original(&plan,&t0)));
    }
    if e["kind"]=="control" {
        let q=climax_contracts::wire::decode(crate::text(&e["request"]).as_bytes(),"supervisor-request",false)?;
        let q=q.value();
        if e["rejected"]==true {return maintenance();}
        let k=crate::model::key(&q["owner"],crate::text(&q["attempt_id"]))?;
        let next=p.after.attempt(&k)?;
        if p.before.attempts.get(&k).is_none_or(|old|old.permit.is_none() && next.permit.is_some()) {
            return Ok(("grant",original(&next.plan,&next.t0)));
        }
        let old=p.before.attempt(&k)?;
        if progresses(old,next) {return Ok(("operation",original(&next.plan,&next.t0)));}
        let id=format!("{}:{}",k,crate::text(&q["request_id"]));
        let response=&p.after.exchanges.get(&id).ok_or("capacity_control_binding")?.response["response"];
        // Only the first durable retrieval of a cursor or changed evidence may
        // spend completion credit. Fresh request IDs cannot drain it by polling.
        let retrieved=p.before.exchanges.values().any(|exchange| {
            let r=&exchange.response["response"];
            r["owner"]==q["owner"] && r["attempt_id"]==q["attempt_id"]
                && r["plan_digest"]==q["plan_digest"] && r["action"]==q["action"]
                && r["disposition"]!="rejected"
                && if q["action"]=="collect" {r["cursor"]==q["cursor"] && r["output"]==response["output"]}
                   else {r["evidence_digest"]==response["evidence_digest"]}
        });
        if !retrieved && (q["action"]=="collect" || q["action"]=="status") {
            return Ok(("operation",original(&next.plan,&next.t0)));
        }
        return maintenance();
    }
    let changed=p.after.attempts.iter().filter(|(key,next)|
        p.before.attempts.get(*key).is_none_or(|old|progresses(old,next))).collect::<Vec<_>>();
    if changed.len()!=1 {return maintenance();}
    let (key,next)=changed[0];
    let charge=if p.before.attempts.get(key).is_none_or(|old|old.permit.is_none() && next.permit.is_some()) {
        "grant"
    }else{"operation"};
    Ok((charge,original(&next.plan,&next.t0)))
}
pub(crate) struct Description {pub charge:&'static str,pub original:Value,pub before:Value,pub after:Value,pub digest:String}
pub(crate) fn describe(p:&PendingAppend<'_>,limits:&Value)->Result<Description> {
    let (charge,original)=charge(p)?;
    let before=usage(p.before,p.before_floor,limits)?;
    let after=usage(p.after,p.after_floor,limits)?;
    let digest=raw_digest(&canonical(&json!({"schema":"climax.supervisor-capacity-write/1",
        "charge":charge,"original":original,"before":before,"after":after,
        "event_sha256":raw_digest(&canonical(p.event)?),"payload_bytes":p.payload_bytes}))?);
    Ok(Description{charge,original,before,after,digest})
}
pub(super) struct Write {client:Client,after:Value}
fn prepared(e:PrepareError)->String {
    e.code().into()
}
impl Write {
    pub fn prepare(runtime:&Runtime,p:&PendingAppend<'_>,writer:&Value)->Result<Self> {
        runtime.check().map_err(err)?;
        let store=runtime.store("supervisor").map_err(err)?;
        need(store["owner"]==*writer,"capacity_original_owner_changed")?;
        let connection=p.connection;
        let p=describe(p,&store["limits"])?;
        let client=Client::write("supervisor",p.charge,p.original,&p.digest,p.before,p.after.clone()).map_err(prepared)?;
        climax_helper::capacity::limit_database(connection,client.database_limit().map_err(|_|"capacity_prepare_uncertain")?)
            .map_err(|_|"capacity_prepare_uncertain")?;
        Ok(Self{client,after:p.after})
    }
    fn maintenance(runtime:&Runtime,state:&State,floor:&Floor,writer:&Value,kind:&str)->Result<Self> {
        runtime.check().map_err(err)?;
        let store=runtime.store("supervisor").map_err(err)?;
        need(store["owner"]==*writer,"capacity_original_owner_changed")?;
        let actual=usage(state,floor,&store["limits"])?;
        let digest=raw_digest(&canonical(&json!({"schema":"climax.supervisor-storage-write/1",
            "kind":kind,"owner":writer,"usage":actual}))?);
        let client=Client::write("supervisor","maintenance",Value::Null,&digest,actual.clone(),actual.clone()).map_err(prepared)?;
        Ok(Self{client,after:actual})
    }
    pub fn complete(self)->Result<()> {self.client.finish(self.after).map_err(|_|"capacity_commit_uncertain".into())}
}
impl ReceiptStore {
    pub fn open_capacity_checked(root:&Path,context:SyntheticContext,minimum:&Floor,floor_path:PathBuf,
        before_writer:impl FnOnce()->Result<()>)->Result<Self> {
        need(context.production(),"not_production")?;
        let runtime=std::sync::Arc::new(Runtime::open().map_err(err)?);
        need(runtime.store("supervisor").map_err(err)?["owner"]==*context.writer(),"capacity_original_owner_changed")?;
        let startup=Client::startup("supervisor").map_err(err)?;
        let pending=startup["pending"].as_array().ok_or("capacity_startup_binding")?;
        need(pending.len()<=1,"capacity_startup_binding")?;
        let (guard,recovering)=if let Some(pending)=pending.first() {
            let owner=pending["original"].clone();
            let (charge,original)=if owner["route"]=="maintenance" {("maintenance",Value::Null)}else{("operation",owner.clone())};
            let guard=Client::recovery("supervisor",charge,original,climax_ipc::text(&pending["transfer"]["write_digest"])?).map_err(err)?;
            need(guard.ready()["original"]==owner && guard.ready()["transfer"]==pending["transfer"],
                "capacity_original_write_required")?;
            (guard,true)
        }else{
            let usage=startup["usage"].clone();
            let digest=raw_digest(&canonical(&json!({"schema":"climax.supervisor-startup-capacity/1",
                "owner":context.writer(),"usage":usage}))?);
            let guard=match Client::write("supervisor","maintenance",Value::Null,&digest,usage.clone(),usage.clone()) {
                Ok(guard)=>guard,
                Err(PrepareError::Refused) if !startup["completion_original"].is_null()=>
                    Client::write("supervisor","storage",startup["completion_original"].clone(),&digest,usage.clone(),usage).map_err(err)?,
                Err(error)=>return Err(err(error)),
            };
            (guard,false)
        };
        let source=climax_ipc::production::ReadSnapshot::open_reserved("supervisor")?;
        need(source.source_path()==root,"capacity_snapshot_source")?;
        let maximum=guard.database_limit().map_err(err)?;
        need(maximum.is_some(),"capacity_database_unqualified")?;
        let mut owner=Self::open_inner(root,context,minimum,before_writer,Some(source),maximum)?;
        owner.attach_production_floor(floor_path,false)?;
        owner.checkpoint_unchecked()?;
        let actual=usage(&owner.state,&owner.floor,&runtime.store("supervisor").map_err(err)?["limits"])?;
        if recovering {
            let original=guard.ready()["original"].clone();
            let receipt=raw_digest(&canonical(&json!({"schema":"climax.supervisor-storage-recovery/1",
                "original":original,"usage":actual,"floor":owner.floor.value()}))?);
            let proof=json!({"original":original,"floor_sha256":actual["floor_sha256"],
                "receipt_sha256":receipt,"outcome":"pending"});
            guard.finish_recovery(actual,proof).map_err(err)?;
        }else{guard.finish(actual).map_err(err)?;}
        runtime.check().map_err(err)?;owner.capacity=Some(runtime);Ok(owner)
    }
    pub(super) fn capacity_checkpoint(&self)->Result<()> {
        self.capacity_maintenance("checkpoint", || self.checkpoint_unchecked())
    }
    pub(super) fn capacity_maintenance(&self,kind:&str,write:impl FnOnce()->Result<()>)->Result<()> {
        let Some(runtime)=&self.capacity else{return write();};
        let guard=match Write::maintenance(runtime,&self.state,&self.floor,self.context.writer(),kind) {
            Ok(guard)=>guard,Err(error)=>{
                if error=="capacity_prepare_uncertain" {self.poisoned.set(true);}
                return Err(error);
            }
        };
        self.poisoned.set(true);
        write()?;
        guard.complete()?;
        self.poisoned.set(false);Ok(())
    }
}

#[cfg(test)]
#[path="storage_completion_bounds_tests.rs"]
mod completion_bounds_tests;
