//! Completion storage for the existing root administrative owner. Native
//! authorization, journal MACs and physical launch tokens remain in that owner.
use super::*;
use std::{os::unix::fs::MetadataExt,path::Path,sync::Arc};
use crate::capacity::{Runtime,admin_write,admin_startup};
pub(super) struct Capacity {runtime:Runtime,pins:Arc<launcher::Pins>,policy:Value}
impl Capacity {
    pub(super) fn open(pins:Arc<launcher::Pins>,policy:&Value)->Result<Arc<Self>> {
        need(rustix::process::geteuid().is_root(),"capacity_admin_root_required")?;
        let runtime=Runtime::open()?;
        let v=runtime.value();let store=runtime.store("admin")?;
        need(v["activation"]==policy["activation"] && v["release"]==policy["release"]
            && v["broker"]==policy["installation"]["broker"]
            && store["owner"]==policy["installation"]["helper"]
            && store["peer"]["image_sha256"]==policy["launcher_sha256"]
            && store["peer"]["asset"]=="bin/climax-admin-launcher","capacity_admin_binding")?;
        let value=Arc::new(Self{runtime,pins,policy:policy.clone()});value.check()?;Ok(value)
    }
    fn check(&self)->Result<()> {
        self.runtime.check()?;
        self.pins.check_capacity(&self.policy,&self.runtime.value()["host_runtime"])?;
        // Keep the caller's pinned native group. Reservations are charged
        // under the group of the independently protected administrative store.
        let peer=&self.runtime.store("admin")?["peer"];
        let state=crate::workload::protected_path(launcher::path(&self.policy["state_root"])?,0,true,true)?;
        need(peer["uid"]==rustix::process::geteuid().as_raw()
            && peer["gid"]==state.metadata()?.gid()
            && self.policy["broker_peer"]["gid"]==rustix::process::getegid().as_raw(),"capacity_admin_allocator")?;
        // These are logical source ceilings, never estimates of remaining disk.
        let limits=&self.runtime.store("admin")?["limits"];
        need(limits["events"].as_u64().is_some_and(|n|n<=store::MAX_EVENTS)
            && limits["attempts"].as_u64().is_some_and(|n|n<=MAX_ATTEMPTS as u64),
            "capacity_admin_limits")?;
        Ok(())
    }
    pub(super) fn usage(&self,state:&State,floor:&Floor)->Result<Value> {
        usage(state,floor,&self.runtime.store("admin")?["limits"])
    }
    pub(super) fn runtime_limits(&self)->Result<Value> {Ok(self.runtime.store("admin")?["limits"].clone())}
    pub(super) fn write_description<T>(&self,p:Description,write:impl FnOnce(Option<u64>)->Result<T>)->Result<T> {
        admin_write(&self.runtime,p.charge,p.original,&p.digest,p.before,p.after,||self.check(),write)
    }
}
pub(super) fn original(plan:&Record,t0:&Record)->Value {
    let p=plan.value();
    json!({"host":{"host_ref":p["identity"]["host_ref"],"host_generation":p["identity"]["host_generation"]},
        "broker":p["components"]["broker"],"operation_id":p["owner"]["operation_id"],
        "request_digest":p["request_fingerprint"],"retry_digest":t0.value()["retry_slot"],
        "route":"admin","generation":1,"native_owner":p["components"]["helper"]})
}
fn usage(state:&State,floor:&Floor,limits:&Value)->Result<Value> {
    Ok(json!({"used":{"events":state.event_count,"attempts":state.row_count(),"exchanges":0},
        "limits":limits,"floor_sha256":raw_digest(&canonical(&floor.value())?)}))
}
pub(super) struct Description {pub charge:&'static str,pub original:Value,pub before:Value,pub after:Value,pub digest:String}
pub(super) fn describe(pending:&PendingAppend<'_>,limits:&Value)->Result<Description> {
    let e=pending.event;
    let (charge,owner)=match string(&e["kind"])? {
        "retention_checkpoint"=>("maintenance",Value::Null),
        "reserve"|"prestart_fence"=> {
            let plan=rec_hex(e,"plan_hex","plan")?;let t0=rec_hex(e,"t0_hex","t0")?;
            (if e["kind"]=="reserve"{"grant"}else{"operation"},original(&plan,&t0))
        },
        "consume"|"fence"=> {
            let request=rec_hex(e,"authorization_hex","helper-authorization")?;
            let plan=rec_hex(request.value(),"plan_hex","plan")?;let t0=rec_hex(e,"t0_hex","t0")?;
            (if e["kind"]=="consume"{"grant"}else{"operation"},original(&plan,&t0))
        },
        _=>{
            let attempt=pending.after.attempts.get(string(&e["key"])?).ok_or("capacity_admin_original")?;
            ("operation",original(&attempt.plan,&attempt.t0))
        },
    };
    let before=usage(pending.before,pending.before_floor,limits)?;
    let after=usage(pending.after,pending.after_floor,limits)?;
    let digest=raw_digest(&canonical(&json!({"schema":"climax.admin-capacity-write/1",
        "charge":charge,"original":owner,"before":before,"after":after,
        "event_sha256":raw_digest(&canonical(e)?)}))?);
    Ok(Description{charge,original:owner,before,after,digest})
}
impl Owner {
    pub(super) fn open_capacity(root:&Path,installation:&Installation,key:[u8;32],minimum:&Floor,
        floor_path:&Path,capacity:Arc<Capacity>)->Result<Self> {
        let mut owner=admin_startup(&capacity.runtime,||capacity.check(),|maximum| {
            let (store,state)=store::Store::open_reserved(root,&installation.fingerprint(),key,minimum,
                ||capacity.check(),maximum)?;
            let mut owner=Self::from_store(store,state,installation,key);
            owner.attach_checkpoint(floor_path)?;
            let actual=capacity.usage(&owner.state,&owner.floor())?;
            Ok((owner,actual))
        })?;
        owner.capacity=Some(capacity);
        owner.recover_incomplete()?;
        Ok(owner)
    }
}
