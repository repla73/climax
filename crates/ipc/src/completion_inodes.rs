//! Reconstitute unused temporary inode capacity only after native storage has
//! been acknowledged. This is the same original journal and common gate, not a
//! new reservation. Logical, image and retained database credit never renews.
use super::*;
pub(super) const MODEL:&str="native-peak-inodes/1";
impl Book {
    pub(super) fn reuse_inodes(&self,v:&Value,part:&Value)->Result<bool> {
        Ok(["ordinary","admin"].contains(&text(&v["original"]["route"])?)
            && self.store(&part["store"])?.get("inode_model").is_some())
    }
    pub(super) fn verify_inode_settlement(&self,v:&Value,part:&Value)->Result<()> {
        let t=&v["transfer"];let Some(s)=t.get("settlement") else{return Ok(());};
        need(self.reuse_inodes(v,part)? && t.get("logical").is_some(),"capacity_inode_settlement_unqualified")?;
        keys(s,&["remaining","database_growth","logical_committed","reconciliation","actual_usage",
            "inventory","retained_inodes","generation","identities","phase"])?;
        need(s["logical_committed"].is_boolean(),"capacity_inode_settlement")?;
        let committed=s["logical_committed"]==true;
        need(s["actual_usage"]==t["logical"][if committed{"after"}else{"before"}],
            "capacity_inode_settlement_floor")?;
        if !s["reconciliation"].is_null() {
            Self::verify_recovery_proof(&v["original"],&s["reconciliation"])?;
            need(s["reconciliation"]["floor_sha256"]==s["actual_usage"]["floor_sha256"],
                "capacity_inode_settlement_floor")?;
        }else{need(committed,"capacity_inode_settlement_floor")?;}
        keys(&s["inventory"],&["bytes","inodes","sha256"])?;
        climax_contracts::schema::validate(&s["inventory"]["sha256"],"digest")?;
        let growth=integer(&s["inventory"]["bytes"])?.saturating_sub(integer(&t["before_native_allocated"])?);
        need(growth<=integer(&t["released"])? && integer(&t["before_remaining"])?.checked_sub(growth)==Some(integer(&s["remaining"])?)
            && integer(&s["inventory"]["inodes"])?.saturating_sub(integer(&t["before_native_inodes"])?)
                ==integer(&s["retained_inodes"])? && integer(&s["retained_inodes"])?
                <=integer(&t["inode_count"])?,"capacity_inode_settlement_bound")?;
        if part.get("database_growth_bytes").is_some() {
            need(integer(&s["database_growth"])?<=database::remaining(part)?,"capacity_database_credit_changed")?;
        }else{need(s["database_growth"]==0,"capacity_database_unqualified")?;}
        need(integer(&part["inode_generation"])?.checked_add(1)==Some(integer(&s["generation"])?)
            && ["allocating","installing"].contains(&text(&s["phase"])?),"capacity_inode_generation")?;
        let ids=s["identities"].as_array().ok_or("capacity_inodes")?;
        need(ids.len()==integer(&part["inodes"])? as usize,"capacity_inodes")?;
        let start=integer(&t["inode_start"])?+integer(&s["retained_inodes"])?;
        let end=integer(&t["inode_start"])?+integer(&t["inode_count"])?;
        for (i,id) in ids.iter().enumerate() {
            if (start..end).contains(&(i as u64)) {
                if s["phase"]=="installing" {need(!id.is_null(),"capacity_inode_missing")?;}
            }else{need(*id==Self::active_inodes(part)?[i],"capacity_inode_credit_changed")?;}
        }
        Ok(())
    }
    pub(super) fn start_inode_settlement(&self,key:&str,entry:&mut Journal,index:usize,
        remaining:u64,database_growth:u64,committed:bool,proof:Option<Value>)->Result<()> {
        let mut v=entry.value()?.clone();let t=&v["transfer"];let part=&v["parts"][index];
        need(t.get("settlement").is_none() && self.reuse_inodes(&v,part)?
            && t.get("logical").is_some(),"capacity_inode_settlement_unqualified")?;
        // Drop old temporary reservations before recording replacements. A
        // crash here still recovers the original native write, not a new one.
        self.consume_inodes(key,&v,index)?;
        let inventory=self.physical_inventory(self.store(&part["store"])?)?;
        let retained=integer(&inventory["inodes"])?.saturating_sub(integer(&t["before_native_inodes"])?);
        need(retained<=integer(&t["inode_count"])?,"capacity_write_inodes_exceeded")?;
        let mut ids=Self::active_inodes(part)?.clone();
        let start=integer(&t["inode_start"])?;let end=start+integer(&t["inode_count"])?;
        for slot in start+retained..end {ids[slot as usize]=Value::Null;}
        let actual=t["logical"][if committed{"after"}else{"before"}].clone();
        v["transfer"]["settlement"]=json!({"remaining":remaining,"database_growth":database_growth,
            "logical_committed":committed,"reconciliation":proof,"actual_usage":actual,"inventory":inventory,
            "retained_inodes":retained,"generation":integer(&part["inode_generation"])?.checked_add(1).ok_or("capacity_inode_generation")?,
            "identities":ids,"phase":"allocating"});
        self.verify_inode_settlement(&v,&v["parts"][index])?;
        entry.publish(v)?;
        #[cfg(test)] crate::capacity_extent::edge(&self.ledger.join(format!("{key}.entry")),"inode_settlement.recorded")?;
        Ok(())
    }
    /// This method never calls the native producer. The protected usage cache
    /// and selected floor must authenticate the already acknowledged write.
    pub(super) fn resume_inode_settlement(&self,key:&str,entry:&mut Journal,index:usize)->Result<()> {
        let mut v=entry.value()?.clone();let part=v["parts"][index].clone();
        self.verify(key,&v)?;self.verify_inode_settlement(&v,&part)?;
        let store=self.store(&part["store"])?;
        let s=v["transfer"]["settlement"].clone();
        need(!s.is_null() && self.physical_inventory(store)?==s["inventory"],"capacity_inode_settlement_inventory")?;
        need(self.database_charge(&part,&v["transfer"],&v["original"])?==integer(&s["database_growth"])?,
            "capacity_database_changed")?;
        let extent=self.part_extent(key,&part)?;let remaining=integer(&s["remaining"])?;
        let (length,blocks)=extent.bytes()?;
        need(length<=integer(&v["transfer"]["before_remaining"])? && blocks>=length,"capacity_extent_reconciliation_required")?;
        if length>remaining {extent.transfer(remaining)?;}else if remaining>0{extent.reserve(remaining)?;}
        extent.verify(remaining)?;
        let start=integer(&v["transfer"]["inode_start"])?+integer(&s["retained_inodes"])?;
        let end=integer(&v["transfer"]["inode_start"])?+integer(&v["transfer"]["inode_count"])?;
        let generation=integer(&s["generation"])?;
        let (uid,gid)=allocation_authority(store)?;
        if s["phase"]=="allocating" {
            for slot in start..end {
                self.check()?;
                let pending=self.rearm_path(key,&part,generation,slot as usize)?;
                let id=v["transfer"]["settlement"]["identities"][slot as usize].clone();
                if id.is_null() {
                    // O_EXCL refuses an unbound create-before-record orphan.
                    // Never adopt a new inode merely because its name matches.
                    let spare=if store.get("allocation_owner").is_some(){
                        crate::capacity_extent::SpareInode::create_as(&pending,uid,gid)?
                    }else{crate::capacity_extent::SpareInode::create(&pending,uid)?};
                    v["transfer"]["settlement"]["identities"][slot as usize]=spare.identity();
                    entry.publish(v.clone())?;
                }else{crate::capacity_extent::SpareInode::open(&pending,uid,&id)?;}
            }
            v["transfer"]["settlement"]["phase"]=json!("installing");entry.publish(v.clone())?;
        }
        let directory=File::open(text(&store["directory"])?).map_err(err)?;
        for slot in start..end {
            self.check()?;
            let pending=self.rearm_path(key,&part,generation,slot as usize)?;
            let target=self.inode_path(key,&part,slot as usize)?;
            let id=&v["transfer"]["settlement"]["identities"][slot as usize];
            match fs::symlink_metadata(&pending) {
                Ok(_)=>{
                    crate::capacity_extent::SpareInode::open(&pending,uid,id)?;
                    rustix::fs::renameat_with(&directory,pending.file_name().ok_or("capacity_path")?,
                        &directory,target.file_name().ok_or("capacity_path")?,rustix::fs::RenameFlags::NOREPLACE).map_err(err)?;
                    #[cfg(test)] crate::capacity_extent::edge(&target,"inode_settlement.named")?;
                },
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                    crate::capacity_extent::SpareInode::open(&target,uid,id)?;
                },Err(e)=>return Err(err(e)),
            }
            directory.sync_all().map_err(err)?;
            #[cfg(test)] crate::capacity_extent::edge(&target,"inode_settlement.directory_durable")?;
            crate::capacity_extent::SpareInode::open(&target,uid,id)?;
        }
        need(self.physical_inventory(store)?==s["inventory"],"capacity_inode_settlement_inventory")?;
        v["parts"][index]["inode_current"]=v["transfer"]["settlement"]["identities"].clone();
        v["parts"][index]["inode_consumed"]=json!(start);
        v["parts"][index]["inode_generation"]=json!(generation);
        self.finish_transfer_record(key,entry,v,index,remaining,integer(&s["database_growth"])?,
            s["logical_committed"]==true,if s["reconciliation"].is_null(){None}else{Some(s["reconciliation"].clone())})
    }
}
