//! A new grant must leave its ORIGINAL enough credit for the qualified remaining
//! completion path in every participating store. Completion and maintenance do
//! not pass this gate: they must be able to spend the retained credit.
use super::*;

pub(super) fn validate_minimum(profile:&Value,stores:&[Value])->Result<()> {
    let Some(minimum)=profile.get("completion_minimum") else {return Ok(());};
    need(["ordinary","admin"].contains(&text(&profile["route"])?),"capacity_completion_minimum_route")?;
    keys(minimum,&["image_growth_bytes","parts"])?;
    need(integer(&minimum["image_growth_bytes"])?<=integer(&profile["image_growth_bytes"])?,
        "capacity_completion_minimum")?;
    let parts=minimum["parts"].as_array().ok_or("capacity_completion_minimum")?;
    let bounds=profile["parts"].as_array().ok_or("capacity_parts")?;
    need(parts.len()==bounds.len(),"capacity_completion_minimum")?;
    let mut seen=std::collections::BTreeSet::new();
    for part in parts {
        let mut fields=vec!["store","bytes","inodes","slots"];
        if part.get("database_growth_bytes").is_some(){fields.push("database_growth_bytes");}
        keys(part,&fields)?;
        need(seen.insert(text(&part["store"])?),"capacity_completion_minimum")?;
        let bound=bounds.iter().find(|p|p["store"]==part["store"]).ok_or("capacity_completion_minimum")?;
        let store=stores.iter().find(|s|s["name"]==part["store"]).ok_or("capacity_store")?;
        database::bound(part,store)?;
        if bound.get("database_growth_bytes").is_some() {
            need(integer(&part["database_growth_bytes"])?<=integer(&bound["database_growth_bytes"])?,
                "capacity_completion_minimum")?;
        }
        for field in ["bytes","inodes"] {
            need(integer(&part[field])?>0 && integer(&part[field])?<=integer(&bound[field])?,
                "capacity_completion_minimum")?;
        }
        need(integer(&part["bytes"])?%integer(&store["mount"]["allocation_unit"])?==0,
            "capacity_completion_minimum")?;
        keys(&part["slots"],&["events","attempts","exchanges"])?;
        for field in ["events","attempts","exchanges"] {
            need(integer(&part["slots"][field])?<=integer(&bound["slots"][field])?,
                "capacity_completion_minimum")?;
        }
        need(integer(&part["slots"]["events"])?>0,"capacity_completion_minimum")?;
    }
    Ok(())
}

fn retain(available:u64,charge:u64,minimum:u64)->Result<()> {
    need(available.checked_sub(charge).is_some_and(|left|left>=minimum),
        "capacity_grant_completion_minimum")
}
fn remaining(profile:&Value,entry:Option<&Value>,name:&str,peak:u64,inodes:u64,
    logical:&Value,image_growth:u64,database_peak:u64)->Result<()> {
    let minimum=profile.get("completion_minimum").ok_or("capacity_completion_minimum_required")?;
    need(["ordinary","admin"].contains(&text(&profile["route"])?),"capacity_completion_minimum_route")?;
    let parts=profile["parts"].as_array().ok_or("capacity_parts")?;
    need(parts.iter().any(|p|p["store"]==name),"capacity_part")?;
    let available=integer(&profile["image_growth_bytes"])?.checked_sub(
        entry.map(|v|integer(&v["image_consumed"])).transpose()?.unwrap_or(0))
        .ok_or("capacity_image_credit_changed")?;
    retain(available,image_growth,integer(&minimum["image_growth_bytes"])?)?;
    for bound in parts {
        let m=minimum["parts"].as_array().ok_or("capacity_completion_minimum")?.iter()
            .find(|p|p["store"]==bound["store"]).ok_or("capacity_completion_minimum")?;
        let current=entry.map(|v|v["parts"].as_array().ok_or("capacity_parts")?.iter()
            .find(|p|p["store"]==bound["store"]).ok_or("capacity_part")).transpose()?;
        let selected=bound["store"]==name;
        let bytes=current.map(|p|integer(&p["remaining"])).transpose()?.unwrap_or(integer(&bound["bytes"])?);
        let available_inodes=integer(&bound["inodes"])?.checked_sub(
            current.map(|p|integer(&p["inode_consumed"])).transpose()?.unwrap_or(0))
            .ok_or("capacity_inode_credit_changed")?;
        // Peak, rather than optimistic net growth, protects the completion
        // envelope even if this grant consumes its entire qualified write window.
        retain(bytes,if selected{peak}else{0},integer(&m["bytes"])?)?;
        if bound.get("database_growth_bytes").is_some() {
            let available=current.map(database::remaining).transpose()?.unwrap_or(integer(&bound["database_growth_bytes"])?);
            retain(available,if selected{database_peak.min(available)}else{0},integer(&m["database_growth_bytes"])?)?;
        }
        retain(available_inodes,if selected{inodes}else{0},integer(&m["inodes"])?)?;
        for field in ["events","attempts","exchanges"] {
            let available=integer(&bound["slots"][field])?.checked_sub(
                current.map(|p|integer(&p["consumed_slots"][field])).transpose()?.unwrap_or(0))
                .ok_or("capacity_logical_credit_changed")?;
            retain(available,if selected{integer(&logical[field])?}else{0},integer(&m["slots"][field])?)?;
        }
    }
    Ok(())
}
impl Book {
    /// Read-only check before even preparing a new original. Bounds come from
    /// the immutable qualified profile, never from a request's estimate.
    pub fn check_new_grant(&self,profile:&str,name:&str,peak:u64,inodes:u64,
        before:&Value,after:&Value)->Result<()> {
        if self.policy.get("legacy").is_some(){self.native_usage()?.check_legacy_write(self,"grant",before,after)?;}
        let profile=self.qualified_profile(profile)?;
        let store=self.store(&json!(name))?;
        need(peak>0 && peak%integer(&store["mount"]["allocation_unit"])?==0,
            "capacity_completion_exhausted")?;
        let logical=logical_charge(before,after,store,false)?;
        remaining(&profile,None,name,peak,inodes,&logical,image_charge(before,after,store)?,
            store.get("database").map(|q|integer(&q["write_bytes"])).transpose()?.unwrap_or(0).min(peak))
    }
    /// Recheck the original's actual remaining credit under the SAME Book gate
    /// that will release the native write window. This includes other stores,
    /// unchanged floors and repeated grants of an existing original.
    pub fn check_grant_remaining(&self,binding:&Value,name:&str,peak:u64,inodes:u64,
        before:&Value,after:&Value)->Result<()> {
        if self.policy.get("legacy").is_some(){self.native_usage()?.check_legacy_write(self,"grant",before,after)?;}
        let (_,record)=self.get(binding)?;let entry=record.value()?;
        need(entry["state"]=="admitted" && entry["rearm"].is_null(),"capacity_write_recovery_required")?;
        let logical=self.logical_transfer(binding,name,before,after)?;
        self.ready_transfer(binding,name,peak,inodes)?;
        remaining(&self.profile(binding)?,Some(entry),name,peak,inodes,&logical["charge"],
            integer(&logical["image_growth_bytes"])?,
            self.store(&json!(name))?.get("database").map(|q|integer(&q["write_bytes"])).transpose()?.unwrap_or(0).min(peak))
    }
}
