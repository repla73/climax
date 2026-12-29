//! Database-page credit is separate from filesystem slack. A WAL or scratch
//! allocation cannot make a native SQLite ceiling larger. All observations and
//! obligations are serialized by the same Book gate as physical reservations.
use super::*;
use std::io::Read;

pub(super) fn layout(store:&Value)->Result<()> {
    let Some(q)=store.get("database") else{return Ok(());};
    let mut fields=vec!["file","identity","page_size","max_bytes","write_bytes"];
    if q.get("allocation_model").is_some(){fields.push("allocation_model");}
    keys(q,&fields)?;
    let pooled=[CHECKPOINT_POOL_MODEL,MIGRATED_CHECKPOINT_POOL_MODEL].iter().any(|model|q["allocation_model"]==*model);
    let legacy=q["allocation_model"]==LEGACY_DATABASE_MODEL;
    need(q.get("allocation_model").is_none() || pooled || legacy,"capacity_database_model")?;
    if legacy {
        need(store["name"]=="broker" && store["files"].as_array().is_some_and(|v|v.contains(&json!("FORMAT"))),
            "capacity_legacy_database_qualification")?;
    }
    if pooled {
        need(pooled && store["name"]=="broker"
            && q["max_bytes"]==64*1024*1024 && q["write_bytes"]==0
            && store["image_limit_bytes"].as_u64().is_some_and(|n|n>0 && n<=16*1024*1024)
            && store["files"].as_array().is_some_and(|v|v.contains(&json!("FORMAT"))),
            "capacity_checkpoint_pool_qualification")?;
    }
    let name=text(&q["file"])?;
    let expected=match text(&store["name"])? {"broker"=>"broker.sqlite3","supervisor"=>"physical.sqlite3",
        "admin"=>"helper.sqlite3",_=>return Err("capacity_database_store".into())};
    need(name==expected && Path::new(name).components().count()==1
        && matches!(Path::new(name).components().next(),Some(std::path::Component::Normal(_)))
        && store["files"].as_array().is_some_and(|v|v.iter().any(|f|f==name)),
        "capacity_database_path")?;
    keys(&q["identity"],&["dev","ino","uid","gid","mode"])?;
    need(q["identity"]["dev"]==store["data_identity"]["dev"]
        && q["identity"]["uid"]==store["data_identity"]["uid"]
        && q["identity"]["gid"]==store["data_identity"]["gid"]
        && (q["identity"]["mode"]==0o100600 || store["name"]=="broker"
            && store["data_identity"]["mode"]==0o40700
            && [0o100640,0o100644].contains(&integer(&q["identity"]["mode"])?))
        && integer(&q["identity"]["ino"])?>0,
        "capacity_database_identity")?;
    let ceiling=match text(&store["name"])? {
        "broker" if legacy=>SQLITE_MAX_DATABASE_BYTES, "broker"=>64*1024*1024, "supervisor"=>128*1024*1024, "admin"=>256*1024*1024,
        _=>return Err("capacity_database_store".into()),
    };
    need(q["page_size"]==4096 && integer(&q["max_bytes"])?>=4096
        && integer(&q["max_bytes"])?<=ceiling && integer(&q["max_bytes"])?%4096==0
        && (pooled || integer(&q["write_bytes"])?>0) && integer(&q["write_bytes"])?<=integer(&q["max_bytes"])?
        && integer(&q["write_bytes"])?%4096==0,
        "capacity_database_limit")?;
    Ok(())
}
// Historical credits survive selection unchanged. This view is used ONLY for
// profile/minimum validation, never physical admission, observation or writes.
pub(super) fn profile_validation_stores(profile:&Value,stores:&[Value],inheritance:&contract_migration::Inheritance)->Result<Vec<Value>> {
    if !stores.iter().any(|s|s["database"]["allocation_model"]==MIGRATED_CHECKPOINT_POOL_MODEL) {return Ok(stores.to_vec());}
    inheritance.selected()?;
    inherited_validation_stores(profile,stores,inheritance.parent()?.value())
}
pub(super) fn inherited_validation_stores(profile:&Value,stores:&[Value],parent:&Value)->Result<Vec<Value>> {
    let mut result=stores.to_vec();
    let original=parent["profiles"].as_array().ok_or("capacity_profiles")?.iter().find(|p|p["name"]==profile["name"]);
    let Some(original)=original else {return Ok(result);};
    need(original==profile,"capacity_original_profile_changed")?;
    for store in &mut result {
        if store["database"]["allocation_model"]!=MIGRATED_CHECKPOINT_POOL_MODEL {continue;}
        let old=parent["stores"].as_array().ok_or("capacity_stores")?.iter().find(|s|s["name"]==store["name"]).ok_or("capacity_store")?;
        need(store["name"]=="broker" && old["database"]["allocation_model"]==LEGACY_DATABASE_MODEL,"capacity_legacy_database_qualification")?;
        layout(old)?;
        // Preserve the authenticated predecessor ceiling, not SQLite's global
        // maximum and not a newly increased selected database allocation.
        store["database"]["max_bytes"]=old["database"]["max_bytes"].clone();
    }
    Ok(result)
}
pub(super) fn bound(part:&Value,store:&Value)->Result<()> {
    if let Some(q)=store.get("database") {
        let n=integer(&part["database_growth_bytes"])?;
        need(n%4096==0 && n<=integer(&q["max_bytes"])? && n<=integer(&part["bytes"])?
            && (q["allocation_model"]!=CHECKPOINT_POOL_MODEL || n==0), "capacity_database_bound")
    }else{
        need(part.get("database_growth_bytes").is_none(),"capacity_database_unqualified")
    }
}
pub(super) fn remaining(part:&Value)->Result<u64> {
    match part.get("database_growth_bytes") {
        Some(_)=>maintenance_extension::database_bytes(part)?.checked_sub(integer(&part["database_consumed"])?)
            .ok_or("capacity_database_credit_changed".into()),
        None=>Ok(0),
    }
}
pub(super) fn observe(book:&Book,store:&Value)->Result<Value> {
    observe_window(book,store,false)
}
fn observe_window(book:&Book,store:&Value,legacy_checkpoint:bool)->Result<Value> {
    let q=store.get("database").ok_or("capacity_database_unqualified")?;
    let root=selected_data(store)?;let path=root.join(text(&q["file"])?);
    let mut file=OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(&path).map_err(err)?;
    let stamp=|m:&fs::Metadata|(Identity::of(m),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec());
    let m=file.metadata().map_err(err)?;
    need(m.is_file() && m.nlink()==1 && Identity::of(&m).value()==q["identity"]
        && stamp(&m)==stamp(&fs::symlink_metadata(&path).map_err(err)?)
        && m.len()>=4096 && m.len()<=integer(&q["max_bytes"])? && m.len()%4096==0,
        "capacity_database_identity")?;
    let mut header=[0;100];file.read_exact(&mut header).map_err(err)?;
    let pages=u32::from_be_bytes(header[28..32].try_into().map_err(err)?) as u64;
    need(&header[..16]==b"SQLite format 3\0" && header[16..18]==[16,0]
        && header[24..28]==header[92..96] && pages.checked_mul(4096)==Some(m.len()),
        "capacity_database_header")?;
    if [CHECKPOINT_POOL_MODEL,MIGRATED_CHECKPOINT_POOL_MODEL].iter().any(|model|q["allocation_model"]==*model) {
        // Root observes funded pages and the /2 selector. The qualified native
        // reader independently replays the schema, row/work limits and floor.
        // This model never applies to append-only supervisor/admin or /1.
        need(store["name"]=="broker"
            && m.len()>=CHECKPOINT_POOL_MIN_BYTES
            && m.blocks().checked_mul(512).is_some_and(|n|n>=m.len())
            && header[20]==0 && header[52..56]==[0;4]
            && header[60..64]==3u32.to_be_bytes()
            && header[68..72]==1129073972u32.to_be_bytes(),"capacity_checkpoint_pool_required")?;
        let path=root.join("FORMAT");
        let mut marker=OpenOptions::new().read(true)
            .custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(&path).map_err(err)?;
        let pin=marker.metadata().map_err(err)?;
        need(pin.is_file() && pin.nlink()==1 && pin.uid()==m.uid() && pin.gid()==m.gid()
            && pin.mode()&0o022==0 && pin.len()==b"climax.broker-store/2\n".len() as u64,
            "capacity_checkpoint_pool_format")?;
        let mut bytes=Vec::new();(&mut marker).take(65).read_to_end(&mut bytes).map_err(err)?;
        need(bytes==b"climax.broker-store/2\n" && stamp(&pin)==stamp(&marker.metadata().map_err(err)?)
            && stamp(&pin)==stamp(&fs::symlink_metadata(path).map_err(err)?),
            "capacity_checkpoint_pool_format")?;
    }
    if q["allocation_model"]==LEGACY_DATABASE_MODEL {
        need(store["name"]=="broker" && book.policy.get("legacy").is_some()
            && header[20]==0 && [1u32.to_be_bytes(),2u32.to_be_bytes()].iter().any(|v|header[60..64]==*v)
            && header[68..72]==1129073972u32.to_be_bytes(),"capacity_legacy_database_required")?;
        usage::legacy::format(book)?;
    }
    // A fresh admission is never based on a main file that omits committed WAL
    // pages. Interrupted transfers are reconciled by the original native owner,
    // which drains its WAL before this observation is used again.
    let wal=root.join(format!("{}-wal",text(&q["file"])?));
    match fs::symlink_metadata(&wal) {
        Ok(w)=>need(w.is_file() && !w.file_type().is_symlink() && w.nlink()==1
            && w.uid()==m.uid() && w.gid()==m.gid() && w.mode()&0o600==0o600
            && w.mode()&0o7777&!(m.mode()&0o7777)==0
            && (w.len()==0 || legacy_checkpoint && q["allocation_model"]==LEGACY_DATABASE_MODEL
                && w.len()<=integer(&book.policy["legacy"]["bounds"]["wal_bytes"])?),
            "capacity_database_checkpoint_required")?,
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),
        Err(e)=>return Err(err(e)),
    }
    need(stamp(&m)==stamp(&file.metadata().map_err(err)?)
        && stamp(&m)==stamp(&fs::symlink_metadata(&path).map_err(err)?),
        "capacity_database_changed")?;
    Ok(json!({"identity":q["identity"],"bytes":m.len()}))
}
impl Book {
    pub(super) fn database_existing_headroom(&self)->Result<Value> {
        let mut observations=serde_json::Map::new();
        for store in self.policy["stores"].as_array().ok_or("capacity_stores")? {
            let Some(q)=store.get("database") else {continue;};
            let actual=observe(self,store)?;
            let remaining=if q["allocation_model"]==MIGRATED_CHECKPOINT_POOL_MODEL {0}
                else {self.database_obligations(&store["name"],None)?};
            need(integer(&actual["bytes"])?.checked_add(remaining)
                .is_some_and(|n|n<=q["max_bytes"].as_u64().unwrap_or(0)),"capacity_database_headroom")?;
            observations.insert(text(&store["name"])?.into(),json!({"actual":actual,"remaining":remaining}));
        }
        Ok(Value::Object(observations))
    }
    pub fn qualified_database(&self,name:&str)->Result<Value> {
        self.check()?;Ok(self.store(&json!(name))?.get("database").cloned().unwrap_or(Value::Null))
    }
    fn database_obligations(&self,store_name:&Value,exclude:Option<&str>)->Result<u64> {
        let mut total=0u64;
        for file in fs::read_dir(&self.ledger).map_err(err)? {
            let file=file.map_err(err)?;let name=file.file_name();
            let name=name.to_str().ok_or("capacity_unknown_ledger")?;
            if name=="writer.lock" || self.uncommitted_preparation(name)? {continue;}
            let key=name.strip_suffix(".entry").ok_or("capacity_unknown_ledger")?;
            let record=self.entry(key)?;let value=record.value()?;
            self.verify_other_for_completion(key,value)?;
            if exclude==Some(key) || value["state"]=="retired" {continue;}
            for part in value["parts"].as_array().ok_or("capacity_parts")?.iter().filter(|p|p["store"]==*store_name) {
                total=total.checked_add(remaining(part)?).ok_or("capacity_overflow")?;
            }
        }
        Ok(total)
    }
    pub(super) fn database_admission(&self,profile:&Value,exclude:Option<&str>)->Result<()> {
        for part in profile["parts"].as_array().ok_or("capacity_parts")? {
            let store=self.store(&part["store"])?;
            let Some(q)=store.get("database") else {continue;};
            let actual=observe(self,store)?;
            if q["allocation_model"]==MIGRATED_CHECKPOINT_POOL_MODEL {continue;}
            let needed=integer(&actual["bytes"])?.checked_add(self.database_obligations(&part["store"],exclude)?)
                .and_then(|n|n.checked_add(integer(&part["database_growth_bytes"]).ok()?))
                .ok_or("capacity_overflow")?;
            need(needed<=integer(&q["max_bytes"])?, "capacity_database_headroom")?;
        }
        Ok(())
    }
    pub(super) fn database_window(&self,key:&str,part:&Value,peak:u64)->Result<Option<Value>> {
        let store=self.store(&part["store"])?;
        let Some(q)=store.get("database") else{return Ok(None);};
        // An existing original maintenance reservation can fund the bounded
        // /1 checkpoint that makes subsequent admission possible. Other routes
        // still require a fully drained WAL. Its existing page credit and the
        // native connection's installed maximum cover the whole checkpoint.
        let entry=self.entry(key)?;
        let original=&entry.value()?["original"];
        let legacy_checkpoint=store["name"]=="broker" && q["allocation_model"]==LEGACY_DATABASE_MODEL
            && original["route"]=="maintenance";
        let before=observe_window(self,store,legacy_checkpoint)?;
        if q["allocation_model"]==MIGRATED_CHECKPOINT_POOL_MODEL {
            return Ok(Some(json!({"max_bytes":before["bytes"],"before":before})));
        }
        let remaining=remaining(part)?;
        let needed=integer(&before["bytes"])?.checked_add(remaining)
            .and_then(|n|n.checked_add(self.database_obligations(&part["store"],Some(key)).ok()?))
            .ok_or("capacity_overflow")?;
        need(needed<=integer(&q["max_bytes"])?, "capacity_database_headroom")?;
        let maximum=integer(&before["bytes"])?.checked_add(remaining.min(peak).min(write_window_bytes(store,part,original)?)).ok_or("capacity_overflow")?;
        Ok(Some(json!({"before":before,"max_bytes":maximum})))
    }
    pub(super) fn verify_database_transfer(&self,part:&Value,transfer:&Value,original:&Value)->Result<()> {
        let store=self.store(&part["store"])?;
        if let Some(q)=store.get("database") {
            let t=&transfer["database"];keys(t,&["before","max_bytes"])?;
            keys(&t["before"],&["identity","bytes"])?;
            let before=integer(&t["before"]["bytes"])?;let maximum=integer(&t["max_bytes"])?;
            need(t["before"]["identity"]==q["identity"] && before>=4096 && before%4096==0
                && maximum>=before && maximum%4096==0 && maximum<=integer(&q["max_bytes"])?
                && maximum-before<=remaining(part)?.min(integer(&transfer["released"])?).min(write_window_bytes(store,part,original)?),
                "capacity_database_transfer_changed")
        }else{need(transfer.get("database").is_none(),"capacity_database_unqualified")}
    }
    pub(super) fn database_charge(&self,part:&Value,transfer:&Value,original:&Value)->Result<u64> {
        self.verify_database_transfer(part,transfer,original)?;
        let Some(t)=transfer.get("database") else{return Ok(0);};
        let actual=observe(self,self.store(&part["store"])?)?;
        need(integer(&actual["bytes"])?<=integer(&t["max_bytes"])?, "capacity_database_write_exceeded")?;
        // Even a failed SQL operation may leave allocated pages. Only actual
        // retained growth is charged, and shrinking never restores credit.
        Ok(integer(&actual["bytes"])?.saturating_sub(integer(&t["before"]["bytes"])?))
    }
}
pub(super) fn write_window_bytes(store:&Value,part:&Value,original:&Value)->Result<u64> {
    // A protected checkpoint is inserted before its old prefix can be
    // deleted. Fund its indivisible write from the existing maintenance
    // reservation; ordinary attempts retain their smaller single-write cap.
    if (store["name"]=="supervisor" || store["name"]=="admin") && store["bounded_execution"]==true
        && original["route"]=="maintenance"
    {
        integer(&part["database_growth_bytes"])
    } else {
        integer(&store["database"]["write_bytes"])
    }
}

impl CompletionWrite {
    /// Exact hard page limit for this already durably prepared transfer. Native
    /// SQLite must install it before its first database mutation.
    pub fn database_limit(&self)->Result<Option<u64>> {
        self.transfer.entry.value()?["transfer"].get("database")
            .map(|t|integer(&t["max_bytes"])).transpose()
    }
}
