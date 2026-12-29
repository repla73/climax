//! Native classification of an already validated broker successor. A request
//! cannot choose the reservation owner, charge class, floor or image size.
use super::*;
use crate::sqlite::PendingWrite;
use climax_helper::capacity::{Client,PrepareError,Runtime};

pub(crate) fn original(op:&crate::store::Operation)->Value {
    let p=op.plan().value();let admin=!p["components"]["helper"].is_null();
    json!({"host":{"host_ref":p["identity"]["host_ref"],"host_generation":p["identity"]["host_generation"]},
        "broker":p["components"]["broker"],"operation_id":p["owner"]["operation_id"],
        "request_digest":p["request_fingerprint"],"retry_digest":op.t0().value()["retry_slot"],
        "route":if admin{"admin"}else{"ordinary"},"generation":1,
        "native_owner":p["components"][if admin{"helper"}else{"supervisor"}]})
}
const POLICY_SELECTION_FIELDS:[&str;3]=[
    "selected","session_continuity_revision","session_continuity_version",
];
fn policy_replaced(parent:&DomainState,next:&DomainState)->bool {
    // Admission records evidence_owners and a clock in the same transaction as
    // a new original. Those are not policy replacement. Offline lease renewal
    // is separately retained and never cancels operations in its transaction.
    POLICY_SELECTION_FIELDS.iter().any(|field| {
        parent.native_policy().and_then(|p|p.get(*field)).filter(|v|!v.is_null())
            !=next.native_policy().and_then(|p|p.get(*field)).filter(|v|!v.is_null())
    })
}
fn policy_maintenance(parent:&DomainState,next:&DomainState)->climax_contracts::Result<()> {
    const MIXED:&str="capacity_mixed_policy_unsupported";
    require(parent.operations.keys().eq(next.operations.keys()),MIXED)?;
    let mut allowed=parent.clone();
    allowed.revision=next.revision;
    allowed.native_policy=next.native_policy.clone();
    let mut cancellations=false;
    for (id,new) in &next.operations {
        let old=&parent.operations[id];
        require(!old.cancel_requested || new.cancel_requested,MIXED)?;
        require(old.retry_actor==new.retry_actor
            || (new.retry_actor.is_none() && new.cancel_requested),MIXED)?;
        let projected=allowed.operations.get_mut(id).ok_or(MIXED)?;
        projected.cancel_requested=new.cancel_requested;
        projected.retry_actor=new.retry_actor.clone();
        require(&*projected==new,MIXED)?;
        cancellations|=old!=new;
    }
    // A local Trust change can clear selected policy along with trust,
    // delegation and quarantine. With no operation change it is maintenance.
    // Cancellation-bearing replacement has the exact apply_native_policy
    // publication shape; no claims, results or evidence accounting can piggyback.
    if cancellations {
        let old=parent.native_policy().ok_or(MIXED)?;
        let new=next.native_policy().ok_or(MIXED)?;
        let mut publication=old.clone();
        let map=publication.as_object_mut().ok_or(MIXED)?;
        for field in POLICY_SELECTION_FIELDS.into_iter().chain(["revision","last_now_ms"]) {
            if let Some(value)=new.get(field) {map.insert(field.into(),value.clone());}
            else {map.remove(field);}
        }
        require(publication==*new,MIXED)?;
    }
    // Comparing the whole domain rejects new/removed originals, T0/T1,
    // consumption/receipt/settlement/recovery, collection and all other state
    // changes, even when a future API combines them with a policy publication.
    require(allowed==*next,MIXED)
}
fn charge<'a>(parent:&DomainState,next:&'a DomainState)->climax_contracts::Result<(&'static str,Option<&'a crate::store::Operation>)> {
    if policy_replaced(parent,next) {
        policy_maintenance(parent,next)?;
        return Ok(("maintenance",None));
    }
    let collections=next.output_collections.iter().filter(|(key,row)|
        parent.output_collections.get(*key)!=Some(*row)).map(|(_,row)|row).collect::<Vec<_>>();
    if !collections.is_empty() {
        require(collections.len()==1,"capacity_bulk_collection_unsupported")?;
        require(parent.operations()==next.operations()
            || crate::retry_collection::atomic_successor(parent,next,collections[0])?,
            "capacity_bulk_collection_unsupported")?;
        let operation=next.operation(&collections[0]["owner"])?;
        if collections[0]["acknowledged"]==true || operation.result_disposable() {
            return Ok(("maintenance",None));
        }
        return Ok(("operation",Some(operation)));
    }
    let changed=next.operations().iter().filter(|(id,op)|parent.operations().get(*id)!=Some(*op)).collect::<Vec<_>>();
    let grants=changed.iter().filter(|(id,op)|parent.operations().get(*id)
        .is_none_or(|old|op.attempts().len()>old.attempts().len())).count();
    // Native broker transactions grant exactly one original at a time. A
    // future bulk API cannot silently pay admission from maintenance credit.
    require(grants==0 || changed.len()==1,"capacity_bulk_grant_unsupported")?;
    if changed.len()!=1 {return Ok(("maintenance",None));}
    let (id,new)=changed[0];
    let Some(old)=parent.operations().get(id) else {return Ok(("admit",Some(new)));};
    require(original(old)==original(new),"capacity_original_owner_changed")?;
    if new.attempts().len()>old.attempts().len() {return Ok(("grant",Some(new)));}
    let progresses=old.prestart()!=new.prestart() || old.settlement()!=new.settlement()
        || old.cancel_requested()!=new.cancel_requested()
        || old.attempts().iter().zip(new.attempts()).any(|(a,b)|
            a.consumption()!=b.consumption() || a.receipt()!=b.receipt() || a.settlement()!=b.settlement());
    // Repeated recovery observations, retry actors, clocks, policy and nonces
    // cannot consume the last original's bounded EOF/settlement credit.
    if progresses {Ok(("operation",Some(new)))} else {Ok(("maintenance",None))}
}

#[cfg(test)]
#[path="production_capacity_tests.rs"]
mod tests;
fn native_floor(state:&DomainState,digest:&str,format:&str,migration:Option<&Value>)->Value {
    let mut floor=json!({"revision":state.revision,"sequence":state.sequence,
        "claims":state.claims.len(),"attempts":state.attempt_ids.len(),"digest":digest});
    if format=="climax.broker-store/2" {
        floor["schema"]=json!("climax.broker-floor/2");floor["format"]=json!(format);
        if let Some(reference)=migration {floor["migration"]=reference.clone();}
    }
    floor
}
pub(crate) fn usage(state:&DomainState,floor:&Value,image_bytes:usize,limits:&Value)->climax_contracts::Result<Value> {
    let events=if floor["format"]=="climax.broker-store/2" {
        u64::try_from(state.execution_event_occupancy()).map_err(|_|"bounds_exceeded")?
    }else{state.revision};
    Ok(json!({"used":{"events":events,"attempts":state.attempt_ids.len(),"exchanges":state.claims.len()},
        "limits":limits,"floor_sha256":raw_digest(&canonical(floor)?),"head_bytes":image_bytes}))
}
pub(crate) struct Prepared {pub charge:&'static str,pub original:Value,pub before:Value,pub after:Value,pub digest:String}
pub(crate) fn describe(p:&PendingWrite<'_>,limits:&Value,migration:Option<&Value>)->climax_contracts::Result<Prepared> {
    let (charge,operation)=charge(p.parent,p.next)?;
    let original=operation.map(original).unwrap_or(Value::Null);
    let before_floor=native_floor(p.parent,p.previous_digest,p.format,migration);
    let after_floor=native_floor(p.next,p.digest,p.format,migration);
    let before=usage(p.parent,&before_floor,p.previous_image_bytes,limits)?;
    let after=usage(p.next,&after_floor,p.image_bytes,limits)?;
    let digest=raw_digest(&canonical(&json!({"schema":"climax.broker-capacity-write/1",
        "charge":charge,"original":original,"before":before,"after":after}))?);
    Ok(Prepared{charge,original,before,after,digest})
}
pub(crate) struct Write {client:Client,after:Value}
impl Write {
    pub fn prepare(runtime:&Runtime,pending:&PendingWrite<'_>,migration:Option<&Value>)->climax_contracts::Result<Self> {
        runtime.check().map_err(|_|"capacity_runtime_changed")?;
        let store=runtime.store("broker").map_err(|_|"capacity_runtime_changed")?;
        require(store["owner"]==*pending.parent.broker().value(),"capacity_original_owner_changed")?;
        let p=describe(pending,&store["limits"],migration)?;
        let client=Client::write("broker",p.charge,p.original,&p.digest,p.before,p.after.clone())
            .map_err(|e| e.code())?;
        let maximum=client.database_limit().map_err(|_|"capacity_prepare_uncertain")?;
        let limited=if pending.format=="climax.broker-store/1" {
            climax_helper::capacity::limit_broker_legacy_database(pending.connection,maximum)
        } else {climax_helper::capacity::limit_database(pending.connection,maximum)};
        limited.map_err(|_|"capacity_prepare_uncertain")?;
        Ok(Self{client,after:p.after})
    }
    pub fn maintenance(runtime:&Runtime,state:&DomainState,floor:&Value,image_bytes:usize,kind:&str,value_digest:&str)
        ->climax_contracts::Result<Self> {
        runtime.check().map_err(|_|"capacity_runtime_changed")?;
        let store=runtime.store("broker").map_err(|_|"capacity_runtime_changed")?;
        require(store["owner"]==*state.broker().value(),"capacity_original_owner_changed")?;
        let actual=usage(state,floor,image_bytes,&store["limits"])?;
        let digest=raw_digest(&canonical(&json!({"schema":"climax.broker-storage-write/1",
            "kind":kind,"value_sha256":value_digest,"usage":actual}))?);
        let client=Client::write("broker","maintenance",Value::Null,&digest,actual.clone(),actual.clone())
            .map_err(|e| e.code())?;
        Ok(Self{client,after:actual})
    }
    pub fn complete(self)->climax_contracts::Result<()> {
        self.client.finish(self.after).map_err(|_|"capacity_commit_uncertain")
    }
    pub fn legacy_limit(&self)->climax_contracts::Result<Option<u64>> {
        self.client.database_limit().map_err(|_|"capacity_prepare_uncertain")
    }
}

impl Durable {
    /// The native owner authenticates ALL /1 rows against the independent
    /// floor. Checkpointing changes physical layout only and consumes the
    /// separately admitted maintenance window, never a command's grant.
    pub(crate) fn maintain_legacy(&mut self,mut check:impl FnMut()->Result<()>)->Result<Value> {
        need(!self.poisoned && !self.inner.is_checkpoint(),"legacy_maintenance_required")?;
        let runtime=self.capacity.clone().ok_or("capacity_runtime_required")?;
        let observed=self.protected_floor()?;let independent=minimum(&observed)?;
        let snapshot=self.inner.snapshot()?;let bytes=self.inner.head_image_bytes()?;
        let history=self.inner.legacy_history_proof(&independent)?;
        let anchor=self.anchor.clone();
        let mut unchanged=||->Result<()> {
            check()?;runtime.check().map_err(err)?;
            need(disk::load(&anchor)?==observed,"legacy_independent_floor_changed")
        };
        unchanged()?;
        let write=Write::maintenance(&runtime,&snapshot,&observed,bytes,"legacy_checkpoint",
            &raw_digest(&canonical(&history)?))?;
        self.poisoned=true;
        self.inner.limit_legacy_database(write.legacy_limit()?)?;
        let result=self.inner.legacy_checkpoint_core(&independent,&history,&mut unchanged)?;
        unchanged()?;write.complete()?;unchanged()?;
        self.inner.acknowledge_legacy_maintenance();self.poisoned=false;
        Ok(json!({"schema":"climax.legacy-maintenance-result/1","owner":snapshot.broker().value(),
            "floor":observed,"usage":usage(&snapshot,&observed,bytes,&runtime.store("broker").map_err(err)?["limits"])?,
            "checkpoint":result}))
    }

    // Both pending recovery and fresh maintenance startup can retain a /1 WAL.
    // The existing capacity guard and writer lease remain held until settlement.
    // /2 has its own floor-ack protocol and must not take this legacy checkpoint.
    pub(crate) fn checkpoint_legacy_before_capacity_settlement(&mut self)->Result<()> {
        if !self.inner.is_checkpoint() {self.inner.checkpoint()?;}
        Ok(())
    }

    /// Production startup reserves its inspection copies before the first
    /// scratch or SQLite write. Recovery continues only the ledger's original
    /// pending storage transition, never an execution or a replacement T0.
    pub fn open_capacity_checked(state:&Path,identity:&Record,first:bool,
        before_writer:impl FnOnce()->Result<()>)->Result<Self> {
        need(!first,"initialization_admission_required")?;
        ipc::migration::require_unfenced(state)?;
        let runtime=std::sync::Arc::new(Runtime::open().map_err(err)?);
        need(runtime.store("broker").map_err(err)?["owner"]==*identity.value(),"capacity_original_owner_changed")?;
        let startup=Client::startup("broker").map_err(err)?;
        let pending=startup["pending"].as_array().ok_or("capacity_startup_binding")?;
        need(pending.len()<=1,"capacity_startup_binding")?;
        let (guard,recovering)=if let Some(pending)=pending.first() {
            let original=pending["original"].clone();
            let (charge,owner)=if original["route"]=="maintenance" {("maintenance",Value::Null)}
                else {("operation",original.clone())};
            let guard=Client::recovery("broker",charge,owner,text(&pending["transfer"]["write_digest"])?).map_err(err)?;
            need(guard.ready()["original"]==original && guard.ready()["transfer"]==pending["transfer"],
                "capacity_original_write_required")?;
            (guard,true)
        } else {
            let before=startup["usage"].clone();
            let digest=raw_digest(&canonical(&json!({"schema":"climax.broker-startup-capacity/1",
                "owner":identity.value(),"usage":before}))?);
            let guard=match Client::write("broker","maintenance",Value::Null,&digest,before.clone(),before.clone()) {
                Ok(guard)=>guard,
                Err(PrepareError::Refused) if !startup["completion_original"].is_null()=>
                    Client::write("broker","storage",startup["completion_original"].clone(),&digest,before.clone(),before).map_err(err)?,
                Err(error)=>return Err(err(error)),
            };
            (guard,false)
        };
        // Root policy selects the exact same native source and fixed scratch.
        // The guard already owns the common gate and released physical window.
        let source=disk::ReadSnapshot::open_reserved("broker")?;
        need(source.source_path()==state.join("broker"),"capacity_snapshot_source")?;
        let maximum=guard.database_limit().map_err(err)?;
        need(maximum.is_some(),"capacity_database_unqualified")?;
        let mut owner=Self::open_with_snapshot(state,identity,false,before_writer,Some(source),maximum)?;
        owner.checkpoint_legacy_before_capacity_settlement()?;
        let snapshot=owner.inner.snapshot()?;
        let actual=usage(&snapshot,&owner.protected_floor()?,owner.inner.head_image_bytes()?,
            &runtime.store("broker").map_err(err)?["limits"])?;
        if recovering {
            let original=guard.ready()["original"].clone();
            let receipt=raw_digest(&canonical(&json!({"schema":"climax.broker-storage-recovery/1",
                "original":original,"usage":actual,"floor":owner.protected_floor()?}))?);
            let proof=json!({"original":original,"floor_sha256":actual["floor_sha256"],
                "receipt_sha256":receipt,"outcome":"pending"});
            #[cfg(feature="test-observation")]
            observe_recovery_wal(state,&actual,&proof,&original,&pending[0]["transfer"]["logical"]);
            guard.finish_recovery(actual,proof).map_err(err)?;
        } else {guard.finish(actual).map_err(err)?;}
        runtime.check().map_err(err)?;
        owner.capacity=Some(runtime);
        let owners=owner.snapshot()?.operations().values().map(|o|o.plan().value()["owner"].clone()).collect::<Vec<_>>();
        for original in owners {owner.retire_completion(&original)?;}
        Ok(owner)
    }
}

// Metadata only, before the existing finish call while the SQL owner is alive.
// No checkpoint, replay, extra helper call, contents, paths or unknown error text.
#[cfg(feature="test-observation")]
fn observe_recovery_wal(state:&Path,actual:&Value,proof:&Value,original:&Value,logical:&Value) {
    use std::os::unix::fs::{OpenOptionsExt,MetadataExt};
    let path=state.join("broker/broker.sqlite3-wal");
    let flags=(rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::NONBLOCK).bits() as i32;
    let mut category="open_error";let mut bytes=0;let mut allocated=0;let mut custody=false;let mut stable=false;
    match std::fs::OpenOptions::new().read(true).custom_flags(flags).open(path) {
        Ok(file)=>if let (Ok(a),Ok(b))=(file.metadata(),file.metadata()) {
            category="observed";bytes=a.len();allocated=a.blocks().saturating_mul(512);
            custody=a.is_file() && a.uid()==rustix::process::geteuid().as_raw() && a.nlink()==1 && a.mode()&0o022==0;
            stable=(a.dev(),a.ino(),a.len(),a.mtime(),a.mtime_nsec())==(b.dev(),b.ino(),b.len(),b.mtime(),b.mtime_nsec());
        }else{category="metadata_error"},
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>category="absent",
        Err(_)=>{},
    }
    eprintln!("CLIMAX_TEST_RECOVERY_WAL category={} bytes={} allocated={} custody={} stable={} actual_matches_before={} actual_matches_after={} proof_original={} proof_floor={}",category,bytes,allocated,custody,stable,actual==&logical["before"],actual==&logical["after"],proof["original"]==*original,proof["floor_sha256"]==actual["floor_sha256"]);
}
