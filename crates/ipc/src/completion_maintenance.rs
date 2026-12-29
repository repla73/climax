//! Replenish the single maintenance lane with actual new inode allocations.
//! This never renews an operation, changes an admission receipt, or refunds
//! retained native bytes. Native usage is independently verified by the mediator.
use super::*;

impl Book {
    pub(super) fn active_inodes(part:&Value)->Result<&Vec<Value>> {
        let ids=if part["inode_current"].is_null(){&part["inode_identities"]}else{&part["inode_current"]};
        ids.as_array().ok_or("capacity_inodes".into())
    }
    pub(super) fn verify_rearm(&self,v:&Value)->Result<()> {
        let r=&v["rearm"];if r.is_null(){return Ok(());}
        keys(r,&["store","generation","identities","phase","native_usage"])?;
        need(v["original"]["route"]=="maintenance" && v["state"]=="admitted"
            && v["transfer"].is_null() && ["allocating","installing"].contains(&text(&r["phase"])?),
            "capacity_maintenance_only")?;
        let p=v["parts"].as_array().ok_or("capacity_parts")?.iter().find(|p|p["store"]==r["store"]).ok_or("capacity_part")?;
        need(integer(&p["inodes"])?>0 && p["inode_consumed"]==p["inodes"]
            && integer(&p["inode_generation"])?.checked_add(1)==Some(integer(&r["generation"])?),
            "capacity_inode_generation")?;
        let ids=r["identities"].as_array().ok_or("capacity_inodes")?;
        need(ids.len()==integer(&p["inodes"])? as usize,"capacity_inodes")?;
        if r["phase"]=="installing" {need(ids.iter().all(|id|!id.is_null()),"capacity_inode_missing")?;}
        validate_usage(&r["native_usage"],self.store(&r["store"])?)?;
        Ok(())
    }
    pub(super) fn rearm_path(&self,key:&str,part:&Value,generation:u64,slot:usize)->Result<PathBuf> {
        Ok(Path::new(text(&self.store(&part["store"])?["directory"])?)
            .join(format!("{key}.rearm-{generation}-{slot}")))
    }
    fn maintenance_room(&self,key:&str,v:&Value,index:usize,usage:&Value)->Result<()> {
        let own=&v["parts"][index];let store=self.store(&own["store"])?;
        validate_usage(usage,store)?;
        let mut obligations=json!({"events":0,"attempts":0,"exchanges":0});let mut images=0u64;
        for file in fs::read_dir(&self.ledger).map_err(err)? {
            let file=file.map_err(err)?;let name=file.file_name();let name=name.to_str().ok_or("capacity_unknown_ledger")?;
            if name=="writer.lock" || self.uncommitted_preparation(name)? {continue;}
            let other=name.strip_suffix(".entry").ok_or("capacity_unknown_ledger")?;
            let record=self.entry(other)?;let value=record.value()?;self.verify_other_for_completion(other,value)?;
            if other==key || value["state"]=="retired" {continue;}
            images=images.checked_add(self.remaining_image(value)?).ok_or("capacity_overflow")?;
            for part in value["parts"].as_array().ok_or("capacity_parts")?.iter().filter(|p|p["store"]==own["store"]) {
                for field in ["events","attempts","exchanges"] {
                    let remaining=maintenance_extension::slots(part,field)?.checked_sub(integer(&part["consumed_slots"][field])?)
                        .ok_or("capacity_logical_credit_changed")?;
                    obligations[field]=json!(integer(&obligations[field])?.checked_add(remaining).ok_or("capacity_overflow")?);
                }
            }
        }
        for field in ["events","attempts","exchanges"] {
            let needed=integer(&usage["used"][field])?.checked_add(maintenance_extension::slots(own,field)?)
                .and_then(|n|n.checked_add(integer(&obligations[field]).ok()?)).ok_or("capacity_overflow")?;
            need(needed<=integer(&store["limits"][field])?,"capacity_logical_limit")?;
            need(integer(&usage["used"][field])?>=integer(&v["native_binding"][text(&own["store"])?]["used"][field])?,
                "capacity_native_usage_regressed")?;
        }
        if let Some(limit)=store.get("image_limit_bytes") {
            let profile=self.qualified_profile(text(&v["profile"])?)?;
            let needed=integer(&usage["head_bytes"])?.checked_add(maintenance_extension::image_bytes(v,&profile)?)
                .and_then(|n|n.checked_add(images)).ok_or("capacity_overflow")?;
            need(needed<=integer(limit)?,"capacity_image_headroom")?;
        }
        Ok(())
    }

    /// The durable consuming record already covers lengths through the old
    /// balance. A crash before publication therefore uses normal write recovery.
    pub(super) fn replenish_maintenance(&self,extent:&Extent,store:&Value,net:u64,target:u64)->Result<u64> {
        let extra=std::collections::BTreeMap::from([(text(&store["name"])?.to_owned(),
            target.checked_sub(net).ok_or("capacity_credit_changed")?)]);
        let funded=|check:Result<()>| match check {
            Ok(())=>Ok(true),
            Err(e) if matches!(e.as_str(),"capacity_protected_bytes_unavailable" |
                "capacity_protected_inodes_unavailable")=>Ok(false),
            Err(e)=>Err(e),
        };
        if !funded(self.space_check(None,&extra))? || !extent.try_replenish(net,target)? {
            return Ok(net);
        }
        if !funded(self.protected_margin())? {
            extent.transfer(net)?;
            return Ok(net);
        }
        Ok(target)
    }

    /// Replenish only a qualified maintenance reservation whose previous inode
    /// allowance is fully consumed and native write is already acknowledged.
    /// The caller supplies the current authenticated native floor/usage; the
    /// common gate spans real allocation, per-inode binding and publication.
    ///
    /// An interrupted unbound inode is preserved and refuses this maintenance
    /// lane. Older originals retain their own physical and logical reserves.
    /// No TTL, statvfs credit or allocation from another original is used.
    pub fn rearm_maintenance(&self,binding:&Value,store_name:&str,usage:&Value)->Result<Value> {
        let (key,mut entry)=self.get(binding)?;let mut v=entry.value()?.clone();
        need(binding["route"]=="maintenance" && v["state"]=="admitted"
            && v["transfer"].is_null(),"capacity_maintenance_only")?;
        let index=v["parts"].as_array().ok_or("capacity_parts")?.iter().position(|p|p["store"]==store_name).ok_or("capacity_part")?;
        let part=&v["parts"][index];let store=self.store(&part["store"])?;
        need(integer(&part["inodes"])?>0 && part["inode_consumed"]==part["inodes"],"capacity_maintenance_not_exhausted")?;
        self.no_uncertain_transfer(store,&key)?;self.maintenance_room(&key,&v,index,usage)?;
        self.database_admission(&self.qualified_profile(text(&v["profile"])?)?,Some(&key))?;
        let generation=integer(&part["inode_generation"])?.checked_add(1).ok_or("capacity_inode_generation")?;
        if v["rearm"].is_null() {
            self.protected_margin()?;
            v["rearm"]=json!({"store":store_name,"generation":generation,
                "identities":vec![Value::Null;integer(&part["inodes"])? as usize],
                "phase":"allocating","native_usage":usage});
            entry.publish(v.clone())?;
        }
        need(v["rearm"]["store"]==store_name && v["rearm"]["generation"]==generation,"capacity_original_rearm_required")?;
        let part=v["parts"][index].clone();
        let (uid,gid)=allocation_authority(store)?;
        if v["rearm"]["phase"]=="allocating" {
            for slot in 0..integer(&part["inodes"])? as usize {
                self.check()?;let pending=self.rearm_path(&key,&part,generation,slot)?;
                let id=&v["rearm"]["identities"][slot];
                if id.is_null() {
                    // A prior create-before-bind interruption remains untouched.
                    let spare=if store.get("allocation_owner").is_some(){
                        crate::capacity_extent::SpareInode::create_as(&pending,uid,gid)?
                    }else{crate::capacity_extent::SpareInode::create(&pending,uid)?};
                    v["rearm"]["identities"][slot]=spare.identity();entry.publish(v.clone())?;
                } else {crate::capacity_extent::SpareInode::open(&pending,uid,id)?;}
                self.protected_margin()?;
            }
            v["rearm"]["phase"]=json!("installing");entry.publish(v.clone())?;
        }
        need(v["rearm"]["phase"]=="installing","capacity_original_rearm_required")?;
        let directory=File::open(text(&store["directory"])?).map_err(err)?;
        for slot in 0..integer(&part["inodes"])? as usize {
            self.check()?;
            let pending=self.rearm_path(&key,&part,generation,slot)?;
            let target=self.inode_path(&key,&part,slot)?;let id=&v["rearm"]["identities"][slot];
            match fs::symlink_metadata(&pending) {
                Ok(_)=>{
                    crate::capacity_extent::SpareInode::open(&pending,uid,id)?;
                    rustix::fs::renameat_with(&directory,pending.file_name().ok_or("capacity_path")?,
                        &directory,target.file_name().ok_or("capacity_path")?,rustix::fs::RenameFlags::NOREPLACE).map_err(err)?;
                    #[cfg(test)] crate::capacity_extent::edge(&target,"maintenance.inode_named")?;
                },
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                    crate::capacity_extent::SpareInode::open(&target,uid,id)?;
                },Err(e)=>return Err(err(e)),
            }
            directory.sync_all().map_err(err)?;
            #[cfg(test)] crate::capacity_extent::edge(&target,"maintenance.directory_durable")?;
            crate::capacity_extent::SpareInode::open(&target,uid,id)?;
        }
        self.protected_margin()?;self.maintenance_room(&key,&v,index,usage)?;
        v["parts"][index]["inode_current"]=v["rearm"]["identities"].clone();
        v["parts"][index]["inode_consumed"]=json!(0);
        v["parts"][index]["inode_generation"]=json!(generation);
        v["parts"][index]["consumed_slots"]=json!({"events":0,"attempts":0,"exchanges":0});
        if v["parts"][index].get("database_growth_bytes").is_some(){v["parts"][index]["database_consumed"]=json!(0);}
        if store_name=="broker" {v["image_consumed"]=json!(0);}
        v["rearm"]=Value::Null;entry.publish(v.clone())?;
        self.verify(&key,&v)?;self.check()?;Ok(v)
    }
}
