//! Root-held cache of native replay observations under the common Book gate.
//! The cache cannot authenticate an observation by itself. Only the qualified
//! original native producer may supply counts; every publication independently
//! verifies the actual protected floor file at its root-qualified locator.
use super::*;
use std::io::Read;
const SCHEMA:&str="climax.completion-native-usage/1";

#[path="completion_legacy.rs"]
pub(super) mod legacy;

pub struct NativeUsage {journal:Journal,reference:Value,policy_sha256:String}

fn root()->Result<()> {
    need(rustix::process::geteuid().is_root(),"capacity_root_usage_required")
}
fn installer_root()->Result<()> {
    root()?;need(rustix::process::getuid().is_root(),"capacity_root_usage_initialization_required")
}
fn reference(book:&Book)->Result<&Value> {
    book.policy.get("native_usage").ok_or("capacity_native_usage_required".into())
}
pub(super) fn check_layout(book:&Book)->Result<()> {
    legacy::layout(book)?;
    let Some(r)=book.policy.get("native_usage") else {return Ok(());};
    keys(r,&["path","parent_identity","identity","mount","transaction_id","floors"])?;
    need(book.policy["ledger"]["identity"]["uid"]==0,"capacity_root_usage_required")?;
    climax_contracts::schema::validate(&r["transaction_id"],"id")?;
    let p=path(&r["path"])?;let parent=p.parent().ok_or("capacity_usage_path")?;
    directory(parent,&r["parent_identity"])?;
    need(mount(parent)?==r["mount"],"capacity_mount_changed")?;
    need(r["parent_identity"]["uid"]==0 && r["parent_identity"]["gid"]==0
        && r["parent_identity"]["mode"]==0o40700 && !p.starts_with(&book.ledger),
        "capacity_usage_custody")?;
    let m=fs::symlink_metadata(&p).map_err(err)?;
    need(m.is_file() && !m.file_type().is_symlink() && m.nlink()==1
        && m.uid()==0 && m.gid()==0 && m.mode()&0o7777==0o600
        && Identity::of(&m).value()==r["identity"]
        && m.len()==(2*crate::capacity_extent::SLOT) as u64
        && m.blocks().checked_mul(512).is_some_and(|n|n>=m.len()),"capacity_usage_custody")?;
    let floors=r["floors"].as_object().ok_or("capacity_usage_floors")?;
    let stores=book.policy["stores"].as_array().ok_or("capacity_stores")?;
    let native=stores.iter().filter(|s|["broker","supervisor","admin"].iter().any(|n|s["name"]==*n)).count();
    need(!floors.is_empty() && floors.len()==native,"capacity_usage_floors")?;
    for store in stores {
        need(!p.starts_with(text(&store["directory"])?)
            && data_locations(store)?.iter().all(|(data,_)|!p.starts_with(data)),"capacity_store_overlap")?;
        let name=text(&store["name"])?;
        if !["broker","supervisor","admin"].contains(&name){continue;}
        let floor=PathBuf::from(text(floors.get(name).ok_or("capacity_usage_floors")?)?);
        need(auxiliary_files(store)?.iter().any(|(path,_)|*path==floor),"capacity_floor_allocation_missing")?;
    }
    Ok(())
}
fn floor_digest(book:&Book,name:&str)->Result<String> {
    let r=reference(book)?;
    let p=PathBuf::from(text(&r["floors"][name])?);
    let store=book.store(&json!(name))?;
    let (_,pin)=auxiliary_files(store)?.into_iter().find(|(path,_)|*path==p).ok_or("capacity_floor_allocation_missing")?;
    let mut file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(&p).map_err(err)?;
    let stamp=|m:&fs::Metadata| (Identity::of(m),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec());
    let held=file.metadata().map_err(err)?;
    need(held.is_file() && held.nlink()==1 && held.uid() as u64==integer(&pin["uid"])?
        && held.gid() as u64==integer(&pin["gid"])? && held.mode() as u64==integer(&pin["mode"])?
        && held.len()>0 && held.len()<=1_048_576 && stamp(&held)==stamp(&fs::symlink_metadata(&p).map_err(err)?),
        "capacity_native_floor_custody")?;
    let mut raw=Vec::new();(&mut file).take(1_048_577).read_to_end(&mut raw).map_err(err)?;
    let value=crate::decode(&raw)?;
    need(value.is_object() && raw.len() as u64==held.len()
        && stamp(&held)==stamp(&file.metadata().map_err(err)?)
        && stamp(&held)==stamp(&fs::symlink_metadata(&p).map_err(err)?),"capacity_native_floor_changed")?;
    Ok(raw_digest(&raw))
}
fn validate_all(book:&Book,usage:&Value,physical:bool)->Result<()> {
    let floors=reference(book)?["floors"].as_object().ok_or("capacity_usage_floors")?;
    let values=usage.as_object().ok_or("capacity_native_usage")?;
    need(values.len()==floors.len(),"capacity_native_usage")?;
    for name in floors.keys() {
        let value=values.get(name).ok_or("capacity_native_usage")?;
        validate_usage(value,book.store(&json!(name))?)?;
        if physical {need(value["floor_sha256"]==floor_digest(book,name)?,"capacity_native_floor_changed")?;}
    }
    Ok(())
}
impl NativeUsage {
    /// Called only by the existing real-root stopped installer, before sealing
    /// a policy that pins this inode. A socket caller cannot provision or reset.
    /// First publication is anonymous until complete; a lost reply reopens the
    /// same named inode. An unknown/partial old file is retained and refused.
    pub fn provision(path:&Path,transaction_id:&str)->Result<Value> {
        installer_root()?;climax_contracts::schema::validate(&json!(transaction_id),"id")?;
        need(path.is_absolute() && path.components().skip(1).all(|c|matches!(c,std::path::Component::Normal(_))),
            "capacity_usage_path")?;
        let parent=path.parent().ok_or("capacity_usage_path")?;
        need(fs::canonicalize(parent).map_err(err)?==parent,"capacity_usage_path")?;
        let pin=Identity::of(&fs::symlink_metadata(parent).map_err(err)?).value();
        directory(parent,&pin)?;
        need(pin["uid"]==0 && pin["gid"]==0 && pin["mode"]==0o40700,"capacity_usage_custody")?;
        let initial=json!({"schema":SCHEMA,"phase":"uninitialized",
            "transaction_id":transaction_id,"policy_sha256":null,"usage":null,"initial_usage":null});
        let journal=match fs::symlink_metadata(path) {
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Journal::create_root_atomic(path,initial.clone())?,
            Err(e)=>return Err(err(e)),
            Ok(_)=>{
                let journal=Journal::open(path,0)?;let value=journal.value()?;
                need(value["schema"]==SCHEMA && value["transaction_id"]==transaction_id
                    && (value==&initial || value["phase"]=="bound"),"capacity_original_usage_initialization")?;
                // Repeating durability is necessary after an interrupted link
                // acknowledgement. Do not publish or reset either journal slot.
                File::open(path).map_err(err)?.sync_all().map_err(err)?;
                File::open(parent).map_err(err)?.sync_all().map_err(err)?;
                journal
            },
        };
        directory(parent,&pin)?;journal.check()?;
        need(journal.identity()["gid"]==0,"capacity_usage_custody")?;
        Ok(json!({"path":path,"parent_identity":pin,"identity":journal.identity(),"mount":mount(parent)?,
            "transaction_id":transaction_id,"floors":{}}))
    }
    fn check(&self,book:&Book)->Result<()> {
        root()?;book.check()?;
        need(*reference(book)?==self.reference && book.policy_digest==self.policy_sha256,
            "capacity_usage_policy_changed")?;
        self.journal.check()?;
        need(self.journal.identity()==self.reference["identity"],"capacity_usage_custody")?;
        let v=self.journal.value()?;
        let mut fields=vec!["schema","phase","transaction_id","policy_sha256","usage","initial_usage"];
        if book.policy.get("legacy").is_some(){fields.push("legacy");}
        if v.get("contract_migration").is_some(){fields.push("contract_migration");}
        keys(v,&fields)?;legacy::validate(book,&v["legacy"])?;
        let inherited=book.inheritance.prepares() && book.inheritance.accepts(&v["policy_sha256"]);
        need(v["schema"]==SCHEMA && v["phase"]=="bound" && (v["policy_sha256"]==self.policy_sha256 || inherited)
            && v["transaction_id"]==self.reference["transaction_id"],"capacity_usage_uninitialized")?;
        check_migration(book,v)?;
        validate_all(book,&v["initial_usage"],false)?;
        validate_all(book,&v["usage"],false)?;
        for (name,current) in v["usage"].as_object().ok_or("capacity_native_usage")? {
            if book.store(&json!(name))?["bounded_execution"]==true {continue;}
            for field in ["events","attempts","exchanges"] {
                need(integer(&current["used"][field])?>=integer(&v["initial_usage"][name]["used"][field])?,
                    "capacity_native_usage_regressed")?;
            }
        }
        Ok(())
    }
    /// Finish only storage acknowledgements already durably bound to a native
    /// floor. No SQL connection or original effect is opened or replayed here.
    /// A missing or changed cache/floor/inode remains a refusal.
    pub fn finish_inode_settlements(&self,book:&Book)->Result<()> {
        self.check(book)?;
        for file in fs::read_dir(&book.ledger).map_err(err)? {
            let file=file.map_err(err)?;let name=file.file_name();
            let name=name.to_str().ok_or("capacity_unknown_ledger")?;
            if name=="writer.lock" || book.uncommitted_preparation(name)? {continue;}
            let key=name.strip_suffix(".entry").ok_or("capacity_unknown_ledger")?;
            let mut entry=book.entry(key)?;let v=entry.value()?;
            book.verify_other_for_completion(key,v)?;
            let Some(s)=v["transfer"].get("settlement") else {continue;};
            let name=text(&v["transfer"]["store"])?;
            need(self.journal.value()?["usage"][name]==s["actual_usage"]
                && s["actual_usage"]["floor_sha256"]==floor_digest(book,name)?,
                "capacity_inode_settlement_floor")?;
            let index=v["parts"].as_array().ok_or("capacity_parts")?.iter()
                .position(|p|p["store"]==name).ok_or("capacity_part")?;
            book.resume_inode_settlement(key,&mut entry,index)?;
        }
        Ok(())
    }
    /// Exact last acknowledged observations, for same-original recovery only.
    /// This deliberately does not claim the currently selected floors match.
    pub fn retained_for_recovery(&self,book:&Book)->Result<Value> {
        self.check(book)?;Ok(self.journal.value()?["usage"].clone())
    }
    /// New admission requires all independently selected floors to still match.
    pub fn snapshot(&self,book:&Book)->Result<Value> {
        self.check(book)?;let usage=self.journal.value()?["usage"].clone();
        validate_all(book,&usage,true)?;Ok(usage)
    }
    /// Record only the exact before/after observation of an existing original
    /// transfer, after the native producer has replayed/committed its true state.
    /// Cached after -> before is forbidden even if a floor file was replaced.
    pub fn reconcile_transfer(&mut self,book:&Book,original:&Value,actual:&Value)->Result<()> {
        self.check(book)?;
        let pending=book.lookup(original)?;
        need(["consuming","recovery_held"].contains(&text(&pending["state"])?),"capacity_no_pending_transfer")?;
        let t=&pending["transfer"];let logical=t.get("logical").ok_or("capacity_native_usage_required")?;
        let name=text(&t["store"])?;
        need(*actual==logical["before"] || *actual==logical["after"],"capacity_original_write_floor_required")?;
        validate_usage(actual,book.store(&json!(name))?)?;
        need(actual["floor_sha256"]==floor_digest(book,name)?,"capacity_native_floor_changed")?;
        let mut value=self.journal.value()?.clone();let previous=&value["usage"][name];
        need(*previous==logical["before"] || *previous==logical["after"],"capacity_usage_reconciliation_required")?;
        need(!(logical["before"]!=logical["after"] && previous==&logical["after"] && actual==&logical["before"]),"capacity_usage_rollback")?;
        if previous==actual {return Ok(());}
        value["usage"][name]=actual.clone();self.journal.publish(value)?;self.check(book)
    }
}

fn mapped_usage(book:&Book,before:&Value)->Result<Value> {
    let (_,bridge)=book.inheritance.selected()?;let b=bridge.value();
    validate_all(book,before,false)?;
    need(before["broker"]["floor_sha256"]==b["source"]["floor_file"]["sha256"]
        && before["broker"]["floor_sha256"]==raw_digest(&canonical(&b["old_floor"])?)
        && before["broker"]["used"]["events"]==b["old_floor"]["revision"]
        && before["broker"]["used"]["attempts"]==b["old_floor"]["attempts"]
        && before["broker"]["used"]["exchanges"]==b["old_floor"]["claims"]
        && before["broker"]["head_bytes"]==b["target"]["logical_head"]["encoded_bytes"],
        "capacity_migration_usage_mapping")?;
    let mut floor=b["target"]["floor"].clone();
    floor["schema"]=json!("climax.broker-floor/2");floor["format"]=json!("climax.broker-store/2");
    floor["migration"]=bridge.reference();
    let mut after=before.clone();after["broker"]["floor_sha256"]=json!(raw_digest(&canonical(&floor)?));
    Ok(after)
}
fn check_migration(book:&Book,value:&Value)->Result<()> {
    let selected=book.inheritance.selected();
    let Some(m)=value.get("contract_migration") else {
        return need(selected.is_err(),"capacity_migration_usage_required");
    };
    let (transition,bridge)=selected?;
    keys(m,&["transition","bridge","previous","mapped_usage","originals_sha256"])?;
    need(m["transition"]==transition.reference() && m["bridge"]==bridge.reference(),"capacity_migration_usage_changed")?;
    climax_contracts::schema::validate(&m["originals_sha256"],"digest")?;
    let old=&m["previous"];
    let mut fields=vec!["schema","phase","transaction_id","policy_sha256","usage","initial_usage"];
    if old.get("legacy").is_some(){fields.push("legacy");}
    keys(old,&fields)?;
    legacy::validate_qualification(book.inheritance.parent()?.value().get("legacy"),&old["legacy"])?;
    need(old["schema"]==SCHEMA && old["phase"]=="bound" && book.inheritance.accepts(&old["policy_sha256"])
        && old["transaction_id"]==value["transaction_id"] && old["initial_usage"]==value["initial_usage"]
        && mapped_usage(book,&old["usage"])?==m["mapped_usage"],"capacity_migration_usage_changed")?;
    // Later genuine /2 writes advance the cache normally. Retain the complete
    // original /1 cache (including all legacy restriction/requalification data).
    for (name,usage) in m["mapped_usage"].as_object().ok_or("capacity_native_usage")? {
        for field in ["events","attempts","exchanges"] {
            need(integer(&value["usage"][name]["used"][field])?>=integer(&usage["used"][field])?,
                "capacity_migration_usage_regressed")?;
        }
    }
    Ok(())
}

impl Book {
    /// Finish the selected /2 bridge in the SAME preallocated usage journal.
    /// No original receipt, extent, consumed credit or retained legacy record is
    /// rewritten. Only a real-root stopped installer can call this; it must
    /// recheck the original native leases and freshly replayed proof on both
    /// sides. A durable publication with a lost reply resumes forward only.
    pub fn reconcile_migration_usage<F>(&self,mut native: F)->Result<Value>
        where F:FnMut()->Result<Value>
    {
        installer_root()?;self.check()?;
        let (transition,bridge)=self.inheritance.selected()?;
        let t=transition.value();
        let guard_path=Path::new(crate::migration::ROOT_GUARD);
        let raw=crate::read_regular(guard_path,1_048_576)?;
        let guard=ProtectedRootRecord::open_owned(guard_path,&raw_digest(&raw),0,crate::migration::GUARD_SCHEMA)?;
        need(guard.value()["transaction_id"]==t["transaction_id"] && guard.value()["intent"]==t["intent_path"],
            "capacity_original_migration_required")?;
        let r=reference(self)?.clone();let mut journal=Journal::open(Path::new(text(&r["path"])?),0)?;
        need(journal.identity()==r["identity"],"capacity_usage_custody")?;
        let before=journal.value()?.clone();
        let retry=before.get("contract_migration").is_some();
        let old=if retry {&before["contract_migration"]["previous"]}else{&before};
        let mut fields=vec!["schema","phase","transaction_id","policy_sha256","usage","initial_usage"];
        if old.get("legacy").is_some(){fields.push("legacy");}
        keys(old,&fields)?;
        legacy::validate_qualification(self.inheritance.parent()?.value().get("legacy"),&old["legacy"])?;
        need(old["schema"]==SCHEMA && old["phase"]=="bound" && old["transaction_id"]==r["transaction_id"]
            && self.inheritance.accepts(&old["policy_sha256"]),"capacity_migration_original_usage_required")?;
        let usage=mapped_usage(self,&old["usage"])?;validate_all(self,&usage,true)?;
        let inventory=||->Result<String> {
            let mut records=std::collections::BTreeMap::new();
            for file in fs::read_dir(&self.ledger).map_err(err)? {
                let file=file.map_err(err)?;let name=file.file_name();let name=name.to_str().ok_or("capacity_unknown_ledger")?;
                if name=="writer.lock"{continue;}
                let key=name.strip_suffix(".entry").ok_or("capacity_unknown_ledger")?;
                let entry=self.entry(key)?;let v=entry.value()?;self.verify(key,v)?;
                need(["admitted","retired"].contains(&text(&v["state"])?) && v["rearm"].is_null(),
                    "capacity_original_recovery_required")?;
                records.insert(key.to_owned(),raw_digest(&canonical(v)?));
                need(records.len() as u64<=integer(&self.policy["max_owners"])?,"capacity_owner_limit")?;
            }
            self.database_existing_headroom()?;self.protected_margin()?;
            Ok(raw_digest(&canonical(&json!(records))?))
        };
        let originals=inventory()?;
        let proof=json!({"transaction_id":t["transaction_id"],"bridge":bridge.reference(),"usage":usage});
        need(native()?==proof,"capacity_migration_native_proof")?;
        let mut after=json!({"schema":SCHEMA,"phase":"bound","transaction_id":r["transaction_id"],
            "policy_sha256":self.policy_digest,"initial_usage":old["initial_usage"],"usage":usage,
            "contract_migration":{"transition":transition.reference(),"bridge":bridge.reference(),
                "previous":old,"mapped_usage":usage,"originals_sha256":originals}});
        if retry {
            check_migration(self,&before)?;
            need(before==after,"capacity_migration_usage_already_advanced")?;
            after=before;
        }
        guard.check()?;self.check()?;validate_all(self,&usage,true)?;
        need(native()?==proof && inventory()?==originals,"capacity_migration_native_proof")?;
        if !retry {journal.publish(after.clone())?;}
        guard.check()?;self.check()?;validate_all(self,&usage,true)?;
        need(native()?==proof && inventory()?==originals,"capacity_migration_native_proof")?;
        self.native_usage()?;Ok(after["contract_migration"].clone())
    }
    pub fn native_usage(&self)->Result<NativeUsage> {
        root()?;self.check()?;let r=reference(self)?.clone();
        let journal=Journal::open(Path::new(text(&r["path"])?),0)?;
        let usage=NativeUsage{journal,reference:r,policy_sha256:self.policy_digest.clone()};
        usage.check(self)?;Ok(usage)
    }
    /// The real-root original stopped installer must supply freshly replayed
    /// native counts. Their independent floor files are verified here before
    /// initialization; an already bound cache can only be retried identically.
    pub fn initialize_native_usage(&self,transaction_id:&str,usage:&Value)->Result<()> {
        installer_root()?;self.check()?;let r=reference(self)?;
        need(r["transaction_id"]==transaction_id,"capacity_original_usage_initialization")?;
        validate_all(self,usage,true)?;
        let mut journal=Journal::open(Path::new(text(&r["path"])?),0)?;
        need(journal.identity()==r["identity"],"capacity_usage_custody")?;
        let before=journal.value()?;
        let mut fields=vec!["schema","phase","transaction_id","policy_sha256","usage","initial_usage"];
        if before.get("legacy").is_some(){fields.push("legacy");}
        keys(before,&fields)?;
        need(before["schema"]==SCHEMA && before["transaction_id"]==transaction_id,"capacity_original_usage_initialization")?;
        let mut after=json!({"schema":SCHEMA,"phase":"bound","transaction_id":transaction_id,
            "policy_sha256":self.policy_digest,"usage":usage,"initial_usage":usage});
        if self.policy.get("legacy").is_some(){after["legacy"]=legacy::initial(self,usage)?;}
        if *before==after {return Ok(());}
        need(before["phase"]=="uninitialized" && before["policy_sha256"].is_null()
            && before["usage"].is_null() && before["initial_usage"].is_null(),
            "capacity_usage_already_bound")?;
        journal.publish(after)?;self.check()
    }
}
