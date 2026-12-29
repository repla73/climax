//! One cross-process completion-reservation book shared by native owners.
//! This records original bindings and physical slack only. Authentication,
//! native floors, EOF and terminal facts remain the original effect owner's.
use crate::{Result,need,err,keys,text,uint,capacity_extent::{Journal,Extent,Identity}};
use crate::migration::ProtectedRootRecord;
use climax_contracts::canonical::{canonical,raw_digest};
use serde_json::{Value,json};
use std::{fs::{self,File,OpenOptions},os::unix::fs::{MetadataExt,OpenOptionsExt},path::{Path,PathBuf}};
const SCHEMA:&str="climax.completion-capacity/1";
const ENTRY:&str="climax.completion-reservation/1";
pub const RUNTIME_POLICY_PATH:&str="/etc/climax/completion-runtime.json";
pub const INSTALLATION_GUARD_PATH:&str="/etc/climax-completion-install-in-progress.json";
fn installed_capacity_unfenced()->Result<()> {
    match fs::symlink_metadata(INSTALLATION_GUARD_PATH) {
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),
        Err(e)=>Err(err(e)),Ok(_)=>Err("capacity_original_provisioning_required".into()),
    }
}
#[path="completion_runtime_policy.rs"]
mod runtime_policy;
pub use runtime_policy::validate_runtime_policy;
/// Source-qualified fixed page pool for the finite /2 checkpoint representation.
pub const CHECKPOINT_POOL_MODEL:&str="broker-checkpoint-preallocated/1";
pub const CHECKPOINT_POOL_MIN_BYTES:u64=48*1024*1024;
/// Root-bridged /2 pool retaining older promised database credit until EOF.
pub const MIGRATED_CHECKPOINT_POOL_MODEL:&str="broker-migrated-preallocated/1";
#[path="completion_contract_migration.rs"]
mod contract_migration;
#[path="completion_installer.rs"]
mod installer;
pub use installer::installer_action;
/// Existing /1 history can exceed the /2 ceiling. This append-only model
/// requires a separate root legacy qualification and retains original growth
/// credits. It does not extend any /2, supervisor or administrative limit.
pub const LEGACY_DATABASE_MODEL:&str="broker-legacy-append/1";
pub const SQLITE_MAX_DATABASE_BYTES:u64=4_294_967_294*4096;
/// Read-only root-custody capacity policy. This neither opens the reservation
/// Book nor allocates, transfers or retires any capacity.
pub struct ProtectedCapacityPolicy(ProtectedRootRecord);
impl ProtectedCapacityPolicy {
    pub fn open(path:&Path,digest:&str)->Result<Self> {
        ProtectedRootRecord::open_owned(path,digest,0,SCHEMA).map(Self)
    }
    pub fn check(&self)->Result<()> {self.0.check()}
    pub fn value(&self)->&Value {self.0.value()}
    pub fn reference(&self)->Value {self.0.reference()}
}

/// Immutable root selection for the existing helper's finite bookkeeping
/// entrance. No field in this record is an execution or authorization grant.
pub struct RuntimePolicy(ProtectedRootRecord);
impl RuntimePolicy {
    pub fn open_fixed()->Result<Self> {
        use std::io::Read;
        installed_capacity_unfenced()?;
        let path=Path::new(RUNTIME_POLICY_PATH);
        let mut file=OpenOptions::new().read(true)
            .custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(path).map_err(err)?;
        let m=file.metadata().map_err(err)?;
        need(m.is_file() && m.nlink()==1 && m.uid()==0 && m.gid()==0
            && m.mode()&0o7777==0o444 && m.len()>0 && m.len()<=1_048_576,
            "capacity_runtime_policy_custody")?;
        let mut raw=Vec::new();(&mut file).take(1_048_577).read_to_end(&mut raw).map_err(err)?;
        need(raw.len() as u64==m.len(),"capacity_runtime_policy_changed")?;
        let protected=ProtectedRootRecord::open_owned(path,&raw_digest(&raw),0,"climax.completion-runtime/1")?;
        need(Identity::of(&file.metadata().map_err(err)?).value()==Identity::of(&fs::symlink_metadata(path).map_err(err)?).value(),
            "capacity_runtime_policy_changed")?;
        validate_runtime_policy(protected.value())?;installed_capacity_unfenced()?;Ok(Self(protected))
    }
    pub fn value(&self)->&Value {self.0.value()}
    pub fn check(&self)->Result<()> {installed_capacity_unfenced()?;self.0.check()}
    pub fn reference(&self)->Value {self.0.reference()}
}

/// A separate root attestation for running a new release against the SAME
/// immutable reservation contract. It cannot replace a Book, change a database
/// identity, refund credit, or alter any original admission receipt.
pub struct RuntimeRequalification(ProtectedRootRecord);
impl RuntimeRequalification {
    pub fn open(path:&Path,digest:&str)->Result<Self> {
        ProtectedRootRecord::open_owned(path,digest,0,"climax.completion-requalification/1").map(Self)
    }
    pub fn value(&self)->&Value {self.0.value()}
    pub fn check(&self)->Result<()> {self.0.check()}
}

#[path="completion_maintenance.rs"]
mod maintenance;
#[path="completion_maintenance_extension.rs"]
mod maintenance_extension;
#[path="completion_usage.rs"]
mod usage;
#[path="completion_grants.rs"]
mod grants;
#[path="completion_snapshot.rs"]
mod snapshot;
#[path="completion_startup.rs"]
mod startup;
#[path="completion_database.rs"]
mod database;
#[path="completion_inodes.rs"]
mod inodes;
pub use usage::NativeUsage;
pub use usage::legacy::LegacyRequalification;




fn validate_usage(value:&Value,store:&Value)->Result<()> {
    let mut fields=vec!["used","limits","floor_sha256"];
    if store.get("image_limit_bytes").is_some(){fields.push("head_bytes");}
    keys(value,&fields)?;keys(&value["used"],&["events","attempts","exchanges"])?;
    need(value["limits"]==store["limits"],"capacity_limits_changed")?;
    climax_contracts::schema::validate(&value["floor_sha256"],"digest")?;
    for field in ["events","attempts","exchanges"] {
        need(integer(&value["used"][field])?<=integer(&store["limits"][field])?,"capacity_logical_limit")?;
    }
    if let Some(limit)=store.get("image_limit_bytes") {
        need(integer(&value["head_bytes"])?<=integer(limit)?,"capacity_image_headroom")?;
    }
    Ok(())
}
fn image_charge(before:&Value,after:&Value,store:&Value)->Result<u64> {
    if store.get("image_limit_bytes").is_none() {return Ok(0);}
    // Shrinking the current image never refunds an original's future growth
    // allowance. Retained current bytes are checked independently on every use.
    Ok(integer(&after["head_bytes"])?.saturating_sub(integer(&before["head_bytes"])?))
}
fn logical_charge(before:&Value,after:&Value,store:&Value,maintenance:bool)->Result<Value> {
    for value in [before,after] {validate_usage(value,store)?;}
    if before==after {
        need(maintenance,"capacity_native_transition_required")?;
        return Ok(json!({"events":0,"attempts":0,"exchanges":0}));
    }
    need(before["floor_sha256"]!=after["floor_sha256"],"capacity_native_transition_required")?;
    let mut charge=json!({});
    for field in ["events","attempts","exchanges"] {
        let old=integer(&before["used"][field])?;let new=integer(&after["used"][field])?;
        need(new >= old || maintenance && store["bounded_execution"]==true,
            "capacity_native_usage_regressed")?;
        charge[field]=json!(new.saturating_sub(old));
    }
    Ok(charge)
}


fn allocation_owner(store:&Value)->Result<(u32,u32)> {
    let identity=&store["identity"];
    let value=store.get("allocation_owner").unwrap_or(identity);
    let uid:u32=integer(&value["uid"])?.try_into().map_err(err)?;
    let gid:u32=integer(&value["gid"])?.try_into().map_err(err)?;
    need(uid!=u32::MAX && gid!=u32::MAX,"capacity_allocation_owner")?;
    if store.get("allocation_owner").is_some() {
        keys(value,&["uid","gid"])?;
        need(identity["uid"]==0 && identity["gid"]==0 && identity["mode"]==0o40700
            && value["uid"]==store["data_identity"]["uid"] && value["gid"]==store["data_identity"]["gid"],
            "capacity_allocation_owner")?;
    }
    Ok((uid,gid))
}
fn allocation_authority(store:&Value)->Result<(u32,u32)> {
    let (uid,gid)=allocation_owner(store)?;
    let root=rustix::process::geteuid().is_root();
    need(rustix::process::geteuid().as_raw()==uid
        || root && store.get("allocation_owner").is_some(),"capacity_native_mediation_required")?;
    Ok((uid,gid))
}

fn integer(v:&Value)->Result<u64> {let n=uint(v)?;need(n<=i64::MAX as u64,"capacity_bounds")?;Ok(n)}
fn path(v:&Value)->Result<PathBuf> {
    let p=PathBuf::from(text(v)?);
    need(p.is_absolute() && fs::canonicalize(&p).map_err(err)?==p,"capacity_path")?;Ok(p)
}
fn directory(p:&Path,expected:&Value)->Result<()> {
    let m=fs::symlink_metadata(p).map_err(err)?;
    need(m.is_dir() && !m.file_type().is_symlink() && m.mode()&0o022==0 && Identity::of(&m).value()==*expected,"capacity_directory_changed")?;
    for parent in p.ancestors() {
        let m=fs::symlink_metadata(parent).map_err(err)?;
        need(m.is_dir() && !m.file_type().is_symlink() && [0,expected["uid"].as_u64().ok_or("capacity_custody")? as u32].contains(&m.uid())
            && (m.mode()&0o022==0 || m.uid()==0 && m.mode()&0o1000!=0),"capacity_directory_custody")?;
    }
    Ok(())
}
// Only root-qualified finite path/inode alternatives may follow a migration.
// A normal path substitution never selects an owner. During the gap between
// M4 renames there is no matching live broker, so capacity access fails closed.
fn data_locations(store:&Value)->Result<Vec<(PathBuf,Value)>> {
    let mut rows=vec![(PathBuf::from(text(&store["data"])?),store["data_identity"].clone())];
    if let Some(alternatives)=store.get("data_alternatives") {
        need(["broker","candidate","archive"].contains(&text(&store["name"])?),"capacity_data_transition")?;
        let alternatives=alternatives.as_array().ok_or("capacity_data_transition")?;
        need(!alternatives.is_empty() && alternatives.len()<=2,"capacity_data_transition")?;
        for row in alternatives {
            keys(row,&["path","identity"])?;keys(&row["identity"],&["dev","ino","uid","gid","mode"])?;
            let location=PathBuf::from(text(&row["path"])?);
            if store["name"]=="archive" {
                need(location==PathBuf::from(text(&store["data"])?)
                    && row["identity"]["dev"]==store["data_identity"]["dev"] && row["identity"]["ino"]==store["data_identity"]["ino"]
                    && row["identity"]["uid"]==0 && row["identity"]["gid"]==0 && row["identity"]["mode"]==0o40755
                    && store["data_identity"]["mode"]==0o40700,"capacity_archive_sealing_transition")?;
            } else {
                for field in ["dev","uid","gid","mode"] {need(row["identity"][field]==store["data_identity"][field],"capacity_data_transition")?;}
            }
            need(integer(&row["identity"]["ino"])? > 0,"capacity_data_transition")?;
            rows.push((location,row["identity"].clone()));
        }
    }
    for (index,(location,pin)) in rows.iter().enumerate() {
        need(location.is_absolute() && location.components().skip(1).all(|c|matches!(c,std::path::Component::Normal(_)))
            && rows.iter().skip(index+1).all(|other|other!=&(location.clone(),pin.clone())),"capacity_data_transition")?;
    }
    Ok(rows)
}
fn selected_data(store:&Value)->Result<PathBuf> {
    let mut matches=Vec::new();
    for (location,pin) in data_locations(store)? {
        match fs::symlink_metadata(&location) {
            Ok(m) if Identity::of(&m).value()==pin => {
                directory(&location,&pin)?;
                need(fs::canonicalize(&location).map_err(err)?==location,"capacity_path")?;
                matches.push(location);
            },
            Ok(_)=>(),
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),
            Err(e)=>return Err(err(e)),
        }
    }
    if matches.is_empty() && let Some(gap)=store.get("publication_gap") {
        // The root-qualified original remains pinned at its retained locator
        // between the two M4 renames. This makes existing-credit reconciliation
        // possible; fresh admission and fresh transfers are forbidden below.
        let absent=data_locations(store)?.iter().all(|(path,_)|
            fs::symlink_metadata(path).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound));
        need(absent,"capacity_data_identity_changed")?;
        let retained=PathBuf::from(text(&gap["path"])?);
        directory(&retained,&gap["identity"])?;
        need(fs::canonicalize(&retained).map_err(err)?==retained,"capacity_path")?;
        return Ok(retained);
    }
    need(matches.len()==1,"capacity_data_identity_changed")?;Ok(matches.remove(0))
}
// External native floors and their temporary publication files use the
// same physical pool only when their real parent is on that exact mount and
// the allocation is charged to the same native UID. These paths never choose
// a writer or supply an authentication floor.
fn auxiliary_files(store:&Value)->Result<Vec<(PathBuf,Value)>> {
    let Some(rows)=store.get("auxiliary_files") else {return Ok(Vec::new());};
    let rows=rows.as_array().ok_or("capacity_auxiliary_files")?;
    need(!rows.is_empty() && rows.len()<=8,"capacity_auxiliary_files")?;
    let mut seen=std::collections::BTreeSet::new();let mut out=Vec::new();
    for row in rows {
        keys(row,&["path","parent_identity","uid","gid","mode"])?;
        let p=PathBuf::from(text(&row["path"])?);
        need(p.is_absolute() && p.components().skip(1).all(|c|matches!(c,std::path::Component::Normal(_)))
            && seen.insert(p.clone()),"capacity_auxiliary_path")?;
        let parent=p.parent().ok_or("capacity_auxiliary_path")?;
        directory(parent,&row["parent_identity"])?;
        need(fs::canonicalize(parent).map_err(err)?==parent && mount(parent)?==store["mount"],
            "capacity_auxiliary_mount")?;
        need(row["uid"]==store["data_identity"]["uid"] && row["gid"]==store["data_identity"]["gid"]
            && [0o100400,0o100600].contains(&integer(&row["mode"])?)
            && [0,integer(&store["data_identity"]["uid"])?].contains(&integer(&row["parent_identity"]["uid"])?),
            "capacity_auxiliary_owner")?;
        out.push((p,row.clone()));
    }
    Ok(out)
}
fn in_publication_gap(store:&Value)->Result<bool> {
    match store.get("publication_gap") {
        Some(gap)=>Ok(selected_data(store)?==Path::new(text(&gap["path"])?)),
        None=>Ok(false),
    }
}


/// Stable allocator identity. Linux mount IDs are namespace/boot-local and
/// cannot be persisted as a reservation identity. UUID + exact device/inodes
/// still refuse a different filesystem or store; this alone is not filesystem
/// durability, quota, or native-store qualification.
#[allow(unsafe_code)]
pub fn allocation_identity(p:&Path)->Result<Value> {
    use std::os::fd::AsRawFd;
    let f=File::open(p).map_err(err)?;
    let mut generic=[0u8;17];
    // SAFETY: fixed Linux UUID ioctls with exact output buffers. No pathname,
    // mutable filesystem operation, or caller-selected request reaches ioctl.
    let uuid=unsafe {
        if libc::ioctl(f.as_raw_fd(),0x80111500 as libc::c_ulong,generic.as_mut_ptr())==0 {
            need(generic[0]==16,"capacity_filesystem_uuid_length")?;
            generic[1..].to_vec()
        } else {
            let error=std::io::Error::last_os_error();
            need(matches!(error.raw_os_error(),Some(libc::ENOTTY)|Some(libc::EOPNOTSUPP)),
                "capacity_filesystem_uuid_unavailable")?;
            let mut ext4=[0u8;24];ext4[..4].copy_from_slice(&16u32.to_ne_bytes());
            need(libc::ioctl(f.as_raw_fd(),0x8008662c as libc::c_ulong,ext4.as_mut_ptr())==0,
                "capacity_filesystem_uuid_unavailable")?;
            need(ext4[..4]==16u32.to_ne_bytes() && ext4[4..8]==[0;4],
                "capacity_filesystem_uuid_length")?;
            ext4[8..].to_vec()
        }
    };
    need(uuid.iter().any(|b|*b!=0),"capacity_filesystem_uuid_unavailable")?;
    let stat=rustix::fs::fstatfs(&f).map_err(err)?;
    let space=rustix::fs::fstatvfs(&f).map_err(err)?;
    let unit=space.f_bsize.max(space.f_frsize);
    need(unit>0 && unit.is_power_of_two(),"capacity_allocation_unit")?;
    Ok(json!({"filesystem_uuid":climax_contracts::canonical::hex(&uuid),
        "device":f.metadata().map_err(err)?.dev(),"filesystem_type":stat.f_type,"allocation_unit":unit}))
}
fn mount(p:&Path)->Result<Value> {allocation_identity(p)}

fn host(v:&Value)->Result<()> {
    keys(v,&["host_ref","host_generation"])?;
    climax_contracts::schema::validate(&v["host_ref"],"id")?;
    climax_contracts::schema::validate(&v["host_generation"],"generation")?;Ok(())
}
fn original(v:&Value)->Result<String> {
    keys(v,&["host","broker","operation_id","request_digest","retry_digest","route","generation","native_owner"])?;
    host(&v["host"])?;
    for field in ["broker","native_owner"] {climax_contracts::schema::validate(&v[field],"component")?;}
    climax_contracts::schema::validate(&v["operation_id"],"id")?;
    for field in ["request_digest","retry_digest"] {climax_contracts::schema::validate(&v[field],"digest")?;}
    need(["ordinary","admin","migration","maintenance"].contains(&text(&v["route"])?),"capacity_route")?;
    need(integer(&v["generation"])? > 0,"capacity_generation")?;
    // Route/digest/generation are verified against the existing row. Including
    // them in the locator would let a conflicting retry acquire a second credit.
    Ok(raw_digest(&canonical(&json!([v["host"],v["broker"],v["operation_id"]]))?))
}

pub struct Book {
    protected:Option<ProtectedRootRecord>,policy:Value,policy_digest:String,ledger:PathBuf,
    gate:File,gate_identity:Value,inheritance:contract_migration::Inheritance,
    // flock serializes independent open descriptions, not threads sharing one.
    _not_sync:std::marker::PhantomData<std::cell::Cell<()>>,
}
struct Transfer { key:String, entry:Journal, index:usize, extent:Extent }
struct ReadyTransfer {key:String,entry:Journal,value:Value,index:usize,extent:Extent,remaining:u64,inode_start:u64,before:u64}


/// Owns the cross-process gate until the native database, independent floor and
/// checkpoint have all completed. Dropping this value never acknowledges or
/// refunds a transfer: durable consuming evidence remains for original recovery.
#[must_use = "finish only after the native commit, protected floor and checkpoint"]
pub struct CompletionWrite { book:Book, transfer:Transfer }
impl CompletionWrite {
    pub fn book(&self)->&Book {&self.book}
    pub fn finish_accounted(mut self,actual:&Value)->Result<Book> {
        need(self.transfer.entry.value()?["transfer"].get("logical").is_some()
            && self.transfer.entry.value()?["transfer"]["logical"]["after"]==*actual,
            "capacity_native_usage_changed")?;
        self.book.settle_transfer(&self.transfer.key,&mut self.transfer.entry,
            self.transfer.index,&self.transfer.extent,None)?;
        Ok(self.book)
    }
    pub fn finish(mut self)->Result<Book> {
        need(self.transfer.entry.value()?["transfer"].get("logical").is_none(),"capacity_native_usage_required")?;
        self.book.settle_transfer(&self.transfer.key,&mut self.transfer.entry,
            self.transfer.index,&self.transfer.extent,None)?;
        Ok(self.book)
    }
}
impl Book {
    /// Only an immutable root-custody qualification can choose paths or bounds.
    /// No caller supplied estimate, environment override or fixture flag exists.
    pub fn open(policy:&Path,digest:&str)->Result<Self> {
        let protected=ProtectedRootRecord::open_owned(policy,digest,0,SCHEMA)?;
        let value=protected.value().clone();Self::open_value(value,Some(protected))
    }
    fn open_value(policy:Value,protected:Option<ProtectedRootRecord>)->Result<Self> {
        let mut fields=vec!["schema","host","broker","ledger","gate","stores","profiles","qualification","max_owners"];
        if policy.get("native_usage").is_some(){fields.push("native_usage");}
        if policy.get("legacy").is_some(){fields.push("legacy");}
        if policy.get("predecessor").is_some(){fields.push("predecessor");}
        let inheritance=contract_migration::Inheritance::load(&policy)?;
        keys(&policy,&fields)?;
        need(policy["schema"]==SCHEMA,"capacity_policy")?;
        host(&policy["host"])?;climax_contracts::schema::validate(&policy["broker"],"component")?;
        keys(&policy["qualification"],&["source_sha256","release_sha256","measurement_sha256"])?;
        for name in ["source_sha256","release_sha256","measurement_sha256"] {
            climax_contracts::schema::validate(&policy["qualification"][name],"digest")?;
        }
        need(integer(&policy["max_owners"])? > 0 && integer(&policy["max_owners"])?<=4096,"capacity_owner_limit")?;
        keys(&policy["ledger"],&["path","identity","mount","protected"])?;
        keys(&policy["ledger"]["protected"],&["bytes","inodes"])?;
        need(integer(&policy["ledger"]["protected"]["bytes"])? > 0 && integer(&policy["ledger"]["protected"]["inodes"])? > 0,"capacity_protected_margin")?;
        let ledger=path(&policy["ledger"]["path"])?;directory(&ledger,&policy["ledger"]["identity"])?;
        need(mount(&ledger)?==policy["ledger"]["mount"],"capacity_mount_changed")?;
        keys(&policy["gate"],&["path","identity"])?;
        let gate_path=path(&policy["gate"]["path"])?;
        need(gate_path==ledger.join("writer.lock"),"capacity_gate_path")?;
        let gate=OpenOptions::new().read(true).write(true)
            .custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(&gate_path).map_err(err)?;
        let gate_identity=Identity::of(&gate.metadata().map_err(err)?).value();
        need(gate_identity==policy["gate"]["identity"],"capacity_gate_changed")?;
        gate.try_lock().map_err(|error|match error {
            std::fs::TryLockError::WouldBlock=>"capacity_admission_busy",
            std::fs::TryLockError::Error(_)=>"capacity_gate_lock",
        })?;
        let stores=policy["stores"].as_array().ok_or("capacity_stores")?;
        need(!stores.is_empty() && stores.len()<=7,"capacity_stores")?;
        let mut names=std::collections::BTreeSet::new();let mut locations=Vec::new();
        for store in stores {
            let mut fields=vec!["name","directory","identity","mount","data","data_identity","files","limits","protected"];
            if store.get("data_alternatives").is_some(){fields.push("data_alternatives");}
            if store.get("publication_gap").is_some(){fields.push("publication_gap");}
            if store.get("allocation_owner").is_some(){fields.push("allocation_owner");}
            if store.get("image_limit_bytes").is_some(){fields.push("image_limit_bytes");}
            if store.get("bounded_execution").is_some() {
                fields.push("bounded_execution");
                need(store["bounded_execution"]==true && ["broker","supervisor","admin"].contains(&text(&store["name"])?),
                    "capacity_usage_contract")?;
            }
            if store.get("auxiliary_files").is_some(){fields.push("auxiliary_files");}
            if store.get("directory_only").is_some(){fields.push("directory_only");
                // A migration's path publication changes parent-directory
                // metadata, not the native files already charged elsewhere.
                need(store["name"]=="inspection" && store["directory_only"]==true
                    && store.get("auxiliary_files").is_none() && store.get("database").is_none(),
                    "capacity_directory_only_store")?;
            }
            if store.get("database").is_some(){fields.push("database");}
            if store.get("inode_model").is_some(){fields.push("inode_model");
                need(store["inode_model"]==inodes::MODEL && ["broker","supervisor","admin"].contains(&text(&store["name"])?),"capacity_inode_model")?;
            }
            keys(store,&fields)?;allocation_owner(store)?;database::layout(store)?;
            if let Some(limit)=store.get("image_limit_bytes") {
                need(store["name"]=="broker" && integer(limit)?>0 && integer(limit)?<=16*1024*1024,
                    "capacity_image_qualification")?;
            }
            if store.get("allocation_owner").is_some(){need(policy["ledger"]["identity"]["uid"]==0,"capacity_root_mediator_required")?;}
            if let Some(gap)=store.get("publication_gap") {
                keys(gap,&["path","identity"])?;
                let selected=PathBuf::from(text(&store["data"])?);
                let retained=PathBuf::from(text(&gap["path"])?);
                need(store["name"]=="broker" && gap["identity"]==store["data_identity"]
                    && retained!=selected && retained.parent()==selected.parent()
                    && retained.components().skip(1).all(|c|matches!(c,std::path::Component::Normal(_))),
                    "capacity_publication_gap")?;
            }
            need(["broker","supervisor","admin","installer","candidate","archive","inspection"].contains(&text(&store["name"])? )
                && names.insert(text(&store["name"])?.to_owned()),"capacity_store")?;
            let location=path(&store["directory"])?;directory(&location,&store["identity"])?;
            let data=selected_data(store)?;
            for (possible,_) in data_locations(store)? {
                need(!location.starts_with(&possible) && !possible.starts_with(&location) && location!=ledger
                    && !possible.starts_with(&ledger) && !ledger.starts_with(&possible),"capacity_store_overlap")?;
            }
            need(mount(&location)?==store["mount"] && mount(&data)?==store["mount"],"capacity_mount_changed")?;
            locations.push(location);
            keys(&store["protected"],&["bytes","inodes"])?;
            need(integer(&store["protected"]["bytes"])? > 0 && integer(&store["protected"]["inodes"])? > 0,"capacity_protected_margin")?;
            keys(&store["limits"],&["events","attempts","exchanges"])?;
            for field in ["events","attempts","exchanges"] {integer(&store["limits"][field])?;}
            let files=store["files"].as_array().ok_or("capacity_files")?;
            need(if store["directory_only"]==true {files.is_empty()}
                else {!files.is_empty() && files.len()<=32},"capacity_files")?;
            let mut unique=std::collections::BTreeSet::new();
            for file in files {
                let name=text(file)?;
                need(!name.is_empty() && name.split('/').count()<=2
                    && name.split('/').all(|p|!p.is_empty() && p!="." && p!="..") && unique.insert(name),"capacity_files")?;
            }
        }
        let mut auxiliary=std::collections::BTreeSet::new();
        for store in stores {
            for (file,_) in auxiliary_files(store)? {
                need(auxiliary.insert(file.clone()) && !file.starts_with(&ledger)
                    && locations.iter().all(|p|!file.starts_with(p)),"capacity_store_overlap")?;
                for other in stores {
                    need(other["directory_only"]==true
                        || data_locations(other)?.iter().all(|(data,_)|!file.starts_with(data)),
                        "capacity_store_overlap")?;
                }
            }
        }
        // Stable global gate eliminates cross-mount deadlock. Every participant
        // allocates in the same filesystem/store order while it holds this gate.
        need(locations.iter().enumerate().all(|(i,p)|locations.iter().skip(i+1).all(|q|!p.starts_with(q)&&!q.starts_with(p))),"capacity_store_overlap")?;
        let profiles=policy["profiles"].as_array().ok_or("capacity_profiles")?;
        need(!profiles.is_empty() && profiles.len()<=16,"capacity_profiles")?;
        let mut names=std::collections::BTreeSet::new();
        for p in profiles {
            let mut fields=vec!["name","route","derivation_sha256","image_growth_bytes","parts"];
            if p.get("completion_minimum").is_some(){fields.push("completion_minimum");}
            keys(p,&fields)?;
            integer(&p["image_growth_bytes"])?;
            climax_contracts::schema::validate(&p["name"],"id")?;
            climax_contracts::schema::validate(&p["derivation_sha256"],"digest")?;
            need(names.insert(text(&p["name"])?) && ["ordinary","admin","migration","maintenance"].contains(&text(&p["route"])?),"capacity_profile")?;
            let validation_stores=database::profile_validation_stores(p,stores,&inheritance)?;
            let parts=p["parts"].as_array().ok_or("capacity_parts")?;
            need(!parts.is_empty() && parts.len()<=stores.len(),"capacity_parts")?;
            let mut seen=std::collections::BTreeSet::new();let mut total_inodes=0u64;
            for part in parts {
                let mut fields=vec!["store","bytes","slots","inodes"];
                if part.get("database_growth_bytes").is_some(){fields.push("database_growth_bytes");}
                keys(part,&fields)?;
                database::bound(part,validation_stores.iter().find(|s|s["name"]==part["store"]).ok_or("capacity_store")?)?;
                need(integer(&part["inodes"])?<=128,"capacity_inode_limit")?;
                if ["ordinary","admin"].contains(&text(&p["route"])?)
                    && stores.iter().any(|s|s["name"]==part["store"] && s.get("inode_model").is_some()) {
                    // Both original and current identities plus a pending
                    // replacement set must fit the preallocated journal slot.
                    need(integer(&part["inodes"])?<=32,"capacity_inode_pool_metadata_bound")?;
                }
                total_inodes+=integer(&part["inodes"])?;need(total_inodes<=256,"capacity_inode_limit")?;
                need(seen.insert(text(&part["store"])?) && stores.iter().any(|s|s["name"]==part["store"])
                    && integer(&part["bytes"])? > 0 && integer(&part["bytes"])?%integer(&stores.iter().find(|s|s["name"]==part["store"]).ok_or("capacity_store")?["mount"]["allocation_unit"])?==0,"capacity_part")?;
                keys(&part["slots"],&["events","attempts","exchanges"])?;
                for n in ["events","attempts","exchanges"] {integer(&part["slots"][n])?;}
            }
            if ["ordinary","admin"].contains(&text(&p["route"])?)
                && parts.iter().any(|p|stores.iter().any(|s|s["name"]==p["store"] && s.get("inode_model").is_some())) {
                need(total_inodes<=64,"capacity_inode_pool_metadata_bound")?;
            }
            grants::validate_minimum(p,&validation_stores)?;
        }
        let policy_digest=raw_digest(&canonical(&policy)?);
        let out=Self{protected,policy,policy_digest,ledger,gate,gate_identity,inheritance,_not_sync:std::marker::PhantomData};out.check()?;Ok(out)
    }
    fn check(&self)->Result<()> {
        if let Some(proof)=&self.protected {proof.check()?;}
        self.inheritance.check()?;
        directory(&self.ledger,&self.policy["ledger"]["identity"])?;
        need(mount(&self.ledger)?==self.policy["ledger"]["mount"],"capacity_mount_changed")?;
        let m=self.gate.metadata().map_err(err)?;let n=fs::symlink_metadata(self.ledger.join("writer.lock")).map_err(err)?;
        need(m.is_file() && m.nlink()==1 && m.len()==0 && m.mode()&0o7777==0o600 && n.nlink()==1 && n.len()==0
            && Identity::of(&m).value()==self.gate_identity && Identity::of(&n).value()==self.gate_identity,"capacity_gate_changed")?;
        for s in self.policy["stores"].as_array().ok_or("capacity_stores")? {
            let d=Path::new(text(&s["directory"])?);directory(d,&s["identity"])?;
            let data=selected_data(s)?;
            need(mount(d)?==s["mount"] && mount(&data)?==s["mount"],"capacity_mount_changed")?;
            auxiliary_files(s)?;
        }
        usage::check_layout(self)?;
        Ok(())
    }
    fn uid(&self)->Result<u32> {uint(&self.policy["ledger"]["identity"]["uid"])?.try_into().map_err(err)}
    fn entry(&self,key:&str)->Result<Journal> {Journal::open(&self.ledger.join(format!("{key}.entry")),self.uid()?)}
    fn store(&self,name:&Value)->Result<&Value> {self.policy["stores"].as_array().ok_or("capacity_stores")?.iter().find(|s|s["name"]==*name).ok_or("capacity_store".into())}
    fn extent_path(&self,key:&str,part:&Value)->Result<PathBuf> {
        Ok(Path::new(text(&self.store(&part["store"])?["directory"])?).join(format!("{key}.extent")))
    }
    fn inode_path(&self,key:&str,part:&Value,slot:usize)->Result<PathBuf> {
        Ok(Path::new(text(&self.store(&part["store"])?["directory"])?).join(format!("{key}.inode-{slot}")))
    }
    fn verify_inodes(&self,key:&str,entry:&Value,part:&Value)->Result<()> {
        let ids=Self::active_inodes(part)?;
        let count=integer(&part["inodes"])? as usize;let consumed=integer(&part["inode_consumed"])? as usize;
        need(count<=128 && ids.len()==count && consumed<=count,"capacity_inodes")?;
        let moving=["consuming","recovery_held"].contains(&text(&entry["state"])? ) && entry["transfer"]["store"]==part["store"];
        let end=if moving {
            need(integer(&entry["transfer"]["inode_start"])?==consumed as u64,"capacity_inode_credit_changed")?;
            let end=consumed.checked_add(integer(&entry["transfer"]["inode_count"])? as usize).ok_or("capacity_overflow")?;
            need(end<=count,"capacity_inode_credit_changed")?;end
        } else {consumed};
        let (uid,_)=allocation_owner(self.store(&part["store"])?)?;
        for (slot,id) in ids.iter().enumerate() {
            let path=self.inode_path(key,part,slot)?;
            let present=match fs::symlink_metadata(&path) {Ok(_)=>true,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>false,Err(e)=>return Err(err(e))};
            if part["released"]==true {need(!present,"capacity_retirement_incomplete")?;continue;}
            if id.is_null() {need(entry["state"]=="intent" && !present,"capacity_unknown_inode")?;continue;}
            if slot<consumed {
                if entry["rearm"]["store"]==part["store"] && entry["rearm"]["phase"]=="installing" && present {
                    crate::capacity_extent::SpareInode::open(&path,uid,&entry["rearm"]["identities"][slot])?;
                } else {need(!present,"capacity_inode_credit_changed")?;}
                continue;
            }
            if !present {need(entry["state"]=="retired" || moving && slot<end,"capacity_inode_missing")?;continue;}
            let settlement=&entry["transfer"]["settlement"];
            if moving && settlement["phase"]=="installing" && slot<end
                && slot>=consumed+integer(&settlement["retained_inodes"])? as usize {
                crate::capacity_extent::SpareInode::open(&path,uid,&settlement["identities"][slot])?;
            }else{crate::capacity_extent::SpareInode::open(&path,uid,id)?;}
        }
        Ok(())
    }
    fn release_inodes(&self,key:&str,part:&Value,start:usize,end:usize)->Result<()> {
        let (uid,_)=allocation_owner(self.store(&part["store"])?)?;
        allocation_authority(self.store(&part["store"])?)?;
        for slot in start..end {
            self.check()?;let path=self.inode_path(key,part,slot)?;
            match fs::symlink_metadata(&path) {
                Ok(_)=>crate::capacity_extent::SpareInode::open(&path,uid,&Self::active_inodes(part)?[slot])?.consume()?,
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                    // Idempotence is justified only by the durable consuming or
                    // retired record checked by the calling transition.
                    File::open(path.parent().ok_or("capacity_path")?).map_err(err)?.sync_all().map_err(err)?;
                },Err(e)=>return Err(err(e)),
            }
        }
        Ok(())
    }
    fn consume_inodes(&self,key:&str,v:&Value,index:usize)->Result<()> {
        need(["consuming","recovery_held"].contains(&text(&v["state"])?),"capacity_inode_consumption_required")?;
        need(v["transfer"].get("settlement").is_none(),"capacity_inode_settlement_required")?;
        let start=integer(&v["transfer"]["inode_start"])? as usize;
        let end=start.checked_add(integer(&v["transfer"]["inode_count"])? as usize).ok_or("capacity_overflow")?;
        need(end<=integer(&v["parts"][index]["inodes"])? as usize,"capacity_inode_credit_changed")?;
        self.release_inodes(key,&v["parts"][index],start,end)
    }
    // statvfs is a refusal gate, never an allocation receipt. The physical
    // extent/inode creation below remains mandatory on every actual mount.
    // Existing reservations already reduce f_bavail and must not be subtracted
    // twice. Bind mounts sharing one device consume one summed physical pool.
    fn space_check(&self,profile:Option<&Value>,extra:&std::collections::BTreeMap<String,u64>)->Result<()> {
        let mut pools=std::collections::BTreeMap::<u64,(u128,u128,u128,u128,u128,u128)>::new();
        let mut observe=|p:&Path,margin:&Value,bytes:u128,inodes:u128|->Result<()> {
            let dev=fs::symlink_metadata(p).map_err(err)?.dev();let s=rustix::fs::statvfs(p).map_err(err)?;
            let available=s.f_bavail as u128*s.f_frsize as u128;let free_inodes=s.f_favail as u128;
            let pool=pools.entry(dev).or_insert((available,free_inodes,0,0,0,0));
            pool.0=pool.0.min(available);pool.1=pool.1.min(free_inodes);
            pool.2=pool.2.max(integer(&margin["bytes"])? as u128);pool.3=pool.3.max(integer(&margin["inodes"])? as u128);
            pool.4+=bytes;pool.5+=inodes;Ok(())
        };
        let creating=profile.is_some();
        observe(&self.ledger,&self.policy["ledger"]["protected"],if creating {(2*crate::capacity_extent::SLOT) as u128} else {0},u128::from(creating))?;
        for store in self.policy["stores"].as_array().ok_or("capacity_stores")? {
            let part=profile.and_then(|p|p["parts"].as_array()).and_then(|parts|parts.iter().find(|p|p["store"]==store["name"]));
            let inodes=part.map(|p|integer(&p["inodes"])).transpose()?.unwrap_or(0) as u128+u128::from(part.is_some());
            let mut bytes=part.map(|p|integer(&p["bytes"])).transpose()?.unwrap_or(0) as u128
                +inodes*integer(&store["mount"]["allocation_unit"])? as u128;
            if store["name"]=="broker" && profile.is_some_and(|p|["ordinary","admin"].contains(&p["route"].as_str().unwrap_or("")))
                && let Some(legacy)=self.policy.get("legacy") {
                let b=&legacy["bounds"];need(!b.is_null(),"legacy_measurement_required")?;
                bytes+=integer(&b["write_bytes"])?.max(integer(&b["checkpoint_bytes"])?) as u128
                    +integer(&b["new_margin_bytes"])? as u128;
            }
            bytes += u128::from(extra.get(text(&store["name"])?).copied().unwrap_or(0));
            observe(Path::new(text(&store["directory"])?),&store["protected"],bytes,inodes)?;
        }
        for (_, (free,inodes,margin,inode_margin,needed,new_inodes)) in pools {
            need(free>=margin+needed,"capacity_protected_bytes_unavailable")?;
            need(inodes>=inode_margin+new_inodes,"capacity_protected_inodes_unavailable")?;
        }
        Ok(())
    }
    fn available_for(&self,profile:&Value)->Result<()> {self.space_check(Some(profile),&Default::default())}
    fn protected_margin(&self)->Result<()> {self.space_check(None,&Default::default())}
    fn verify(&self,key:&str,v:&Value)->Result<()> {self.verify_entry(key,v,false,None)}
    // A positively identified, never-admitted intent cannot have dispatched a
    // native write. Keep all its logical obligations and orphan files, but do
    // not let its incomplete allocation prevent an older owner's completion.
    // Unknown/torn records and every possibly admitted state remain strict.
    fn verify_other_for_completion(&self,key:&str,v:&Value)->Result<()> {
        self.verify_entry(key,v,true,None)
    }
    fn verify_entry(&self,key:&str,v:&Value,allow_partial_intent:bool,approved_extension:Option<&str>)->Result<()> {
        keys(v,&["schema","key","original","policy_sha256","profile","state","parts","native_binding","transfer","retirement","reconciliation","image_consumed","rearm","allocation_binding"])?;
        need(v["schema"]==ENTRY && v["key"]==key && original(&v["original"])?==key
            && (v["policy_sha256"]==self.policy_digest || self.inheritance.accepts(&v["policy_sha256"])) && v["original"]["host"]==self.policy["host"]
            && v["original"]["broker"]==self.policy["broker"],"capacity_original_changed")?;
        need(["intent","allocated","admitted","consuming","recovery_held","retired"].contains(&text(&v["state"])?),"capacity_state")?;
        let profile=self.policy["profiles"].as_array().ok_or("capacity_profiles")?.iter().find(|p|p["name"]==v["profile"]).ok_or("capacity_profile")?;
        need(profile["route"]==v["original"]["route"],"capacity_route")?;
        need(integer(&v["image_consumed"])?<=maintenance_extension::image_bytes(v,profile)?,
            "capacity_image_credit_changed")?;
        let parts=v["parts"].as_array().ok_or("capacity_parts")?;
        need(parts.len()==profile["parts"].as_array().ok_or("capacity_parts")?.len(),"capacity_parts")?;
        if ["intent","allocated"].contains(&text(&v["state"])?) {
            need(v["native_binding"]==v["allocation_binding"],"capacity_unadmitted_transition")?;
        }
        let partial_intent=allow_partial_intent && v["state"]=="intent";
        if v["state"]=="intent" {
            need(v["transfer"].is_null() && v["retirement"].is_null() && v["reconciliation"].is_null() && v["image_consumed"]==0,
                "capacity_unadmitted_transition")?;
        }
        for (part,bound) in parts.iter().zip(profile["parts"].as_array().ok_or("capacity_parts")?) {
            let mut fields=vec!["store","bytes","slots","inodes","identity","remaining","consumed","inode_identities","inode_consumed","consumed_slots","inode_generation","inode_current","released"];
            if bound.get("database_growth_bytes").is_some(){fields.extend(["database_growth_bytes","database_consumed"]);}
            if part.get("extension").is_some(){fields.push("extension");}
            keys(part,&fields)?;
            if bound.get("database_growth_bytes").is_some() {
                need(part["database_growth_bytes"]==bound["database_growth_bytes"],"capacity_database_bound_changed")?;
                database::remaining(part)?;
                if v["state"]=="intent" {need(part["database_consumed"]==0,"capacity_unadmitted_transition")?;}
            }
            need(part["released"].is_boolean() && (part["released"]==false || v["state"]=="retired"),
                "capacity_retirement_state")?;
            let store=self.store(&part["store"])?;let name=text(&part["store"])?;
            validate_usage(&v["allocation_binding"][name],store)?;
            validate_usage(&v["native_binding"][name],store)?;
            for field in ["events","attempts","exchanges"] {
                need(store["bounded_execution"]==true ||
                    integer(&v["native_binding"][name]["used"][field])?>=integer(&v["allocation_binding"][name]["used"][field])?,
                    "capacity_native_usage_regressed")?;
            }
            keys(&part["consumed_slots"],&["events","attempts","exchanges"])?;
            for field in ["events","attempts","exchanges"] {need(integer(&part["consumed_slots"][field])?<=maintenance_extension::slots(part,field)?,"capacity_logical_credit_changed")?;}
            for field in ["store","bytes","slots","inodes"] {need(part[field]==bound[field],"capacity_bounds_changed")?;}
            let extension=maintenance_extension::verify_part(v,part,store,approved_extension)?;
            need(integer(&part["remaining"])?.checked_add(integer(&part["consumed"])?)
                ==Some(maintenance_extension::total_bytes(part)?),"capacity_credit_changed")?;
            let ids=part["inode_identities"].as_array().ok_or("capacity_inodes")?;
            let generation=integer(&part["inode_generation"])?;
            need((generation==0 && part["inode_current"].is_null())
                || generation>0 && (v["original"]["route"]=="maintenance" || self.reuse_inodes(v,part)?)
                    && Self::active_inodes(part)?.len()==ids.len(),"capacity_inode_generation")?;
            need(ids.len()==integer(&part["inodes"])? as usize
                && integer(&part["inode_consumed"])?<=integer(&part["inodes"])?,"capacity_inodes")?;
            if v["state"]=="intent" {
                need(part["consumed"]==0 && part["inode_consumed"]==0
                    && ["events","attempts","exchanges"].iter().all(|f|part["consumed_slots"][*f]==0),
                    "capacity_unadmitted_transition")?;
            }
            if partial_intent {continue;}
            if !part["identity"].is_null() {
                let p=self.extent_path(key,part)?;
                let m=match fs::symlink_metadata(&p) {
                    Ok(meta)=>Some(meta),
                    Err(error) if error.kind()==std::io::ErrorKind::NotFound && part["released"]==true=>None,
                    Err(error)=>return Err(err(error)),
                };
                if let Some(m)=m {
                    need(m.is_file() && !m.file_type().is_symlink() && m.nlink()==1 && m.mode()&0o7777==0o600
                        && (m.uid(),m.gid())==allocation_owner(self.store(&part["store"])?)?
                        && Identity::of(&m).value()==part["identity"],"capacity_extent_changed")?;
                    if part["released"]==true {
                        need(m.len()==0 && m.blocks()==0,"capacity_retirement_incomplete")?;
                    }
                    if ["allocated","admitted"].contains(&text(&v["state"])? ) {
                        let remaining=integer(&part["remaining"])?;
                        need((m.len()==remaining || extension==Some(m.len()))
                            && m.blocks().checked_mul(512).ok_or("capacity_overflow")?>=m.len(),
                            "capacity_extent_reconciliation_required")?;
                    }
                }
            } else {need(v["state"]=="intent","capacity_extent_missing")?;}
            self.verify_inodes(key,v,part)?;
        }
        self.verify_rearm(v)?;
        let moving=v["state"]=="consuming" || v["state"]=="recovery_held";
        if moving {
            let t=&v["transfer"];
            let mut fields=vec!["store","released","before_native_allocated","before_remaining","inode_start","inode_count","native_binding","write_digest"];
            if t.get("logical").is_some(){fields.push("logical");}
            if t.get("database").is_some(){fields.push("database");}
            if t.get("before_native_inodes").is_some(){fields.push("before_native_inodes");}
            if t.get("settlement").is_some(){fields.push("settlement");}
            keys(t,&fields)?;
            let part=parts.iter().find(|p|p["store"]==t["store"]).ok_or("capacity_original_transfer_required")?;
            let store=self.store(&t["store"])?;self.verify_database_transfer(part,t,&v["original"])?;
            if self.reuse_inodes(v,part)? {
                integer(&t["before_native_inodes"])?;
                need(t.get("logical").is_some(),"capacity_native_usage_required")?;
            }else{need(t.get("before_native_inodes").is_none() && t.get("settlement").is_none(),"capacity_inode_settlement_unqualified")?;}
            self.verify_inode_settlement(v,part)?;
            need(t["native_binding"]==v["native_binding"] && t["before_remaining"]==part["remaining"]
                && t["inode_start"]==part["inode_consumed"]
                && integer(&t["released"])? > 0 && integer(&t["released"])?<=integer(&t["before_remaining"])?
                && integer(&t["released"])?%integer(&store["mount"]["allocation_unit"])?==0
                && integer(&t["inode_start"])?.checked_add(integer(&t["inode_count"])?)
                    .is_some_and(|n|n<=part["inodes"].as_u64().unwrap_or(0)), "capacity_transfer_changed")?;
            if let Some(logical)=t.get("logical") {
                let mut fields=vec!["before","after","charge","image_growth_bytes"];
                let storage=logical.get("storage_only").is_some();
                if storage {
                    fields.push("storage_only");
                    need(logical["storage_only"]==true && logical["before"]==logical["after"]
                        && ["ordinary","admin"].contains(&text(&v["original"]["route"])?),"capacity_storage_transition")?;
                }
                keys(logical,&fields)?;
                let image_bound=maintenance_extension::image_bytes(v,profile)?;
                need(image_charge(&logical["before"],&logical["after"],store)?==integer(&logical["image_growth_bytes"])?
                    && integer(&v["image_consumed"])?.checked_add(integer(&logical["image_growth_bytes"])?)
                        .is_some_and(|n|n<=image_bound),
                    "capacity_image_credit_changed")?;
                need(logical_charge(&logical["before"],&logical["after"],store,v["original"]["route"]=="maintenance" || storage)?==logical["charge"],
                    "capacity_logical_credit_changed")?;
                for field in ["events","attempts","exchanges"] {
                    let bound=maintenance_extension::slots(part,field)?;
                    need(integer(&part["consumed_slots"][field])?.checked_add(integer(&logical["charge"][field])?)
                        .is_some_and(|n|n<=bound),"capacity_logical_credit_changed")?;
                }
            }
            integer(&t["before_native_allocated"])?;
            if !t["write_digest"].is_null() {climax_contracts::schema::validate(&t["write_digest"],"digest")?;}
        } else {need(v["transfer"].is_null(),"capacity_transfer_changed")?;}
        Ok(())
    }
    fn remaining_image(&self,entry:&Value)->Result<u64> {
        let p=self.policy["profiles"].as_array().ok_or("capacity_profiles")?.iter()
            .find(|p|p["name"]==entry["profile"]).ok_or("capacity_profile")?;
        maintenance_extension::image_bytes(entry,p)?.checked_sub(integer(&entry["image_consumed"])?)
            .ok_or("capacity_image_credit_changed".into())
    }
    fn get(&self,binding:&Value)->Result<(String,Journal)> {
        self.check()?;let key=original(binding)?;let record=self.entry(&key)?;
        self.verify(&key,record.value()?)?;
        need(record.value()?["original"]==*binding,"capacity_original_conflict")?;Ok((key,record))
    }
    /// Idempotent original lookup. A returned record is not execution authority.
    pub fn lookup(&self,binding:&Value)->Result<Value> {let (_,entry)=self.get(binding)?;Ok(entry.value()?.clone())}

    /// Read-only original-transfer inventory for a source-qualified native owner
    /// before it opens a mutable SQLite connection. Cached usage is deliberately
    /// returned separately and is not a claim about the currently selected floor.
    pub fn pending_native_transfers(&self,store_name:&str)->Result<Vec<Value>> {
        Ok(self.startup_inventory(store_name,0,0)?["pending"].as_array().ok_or("capacity_parts")?.clone())
    }
    /// A bounded original candidate for storage-only startup when the separate
    /// maintenance lane is unavailable. It is never an effect or fresh grant.
    pub fn startup_inventory(&self,store_name:&str,peak:u64,inodes:u64)->Result<Value> {
        self.check()?;self.store(&json!(store_name))?;
        let mut rows=std::collections::BTreeMap::new();let mut candidates=std::collections::BTreeMap::new();let mut count=0u64;
        for file in fs::read_dir(&self.ledger).map_err(err)? {
            let file=file.map_err(err)?;let name=file.file_name();
            let name=name.to_str().ok_or("capacity_unknown_ledger")?;
            if name=="writer.lock" || self.uncommitted_preparation(name)? {continue;}
            let key=name.strip_suffix(".entry").ok_or("capacity_unknown_ledger")?;
            let record=self.entry(key)?;let value=record.value()?;
            self.verify_other_for_completion(key,value)?;
            if value["state"]=="admitted" && value["rearm"].is_null()
                && ["ordinary","admin"].contains(&text(&value["original"]["route"])?)
                && value["parts"].as_array().ok_or("capacity_parts")?.iter().any(|p|p["store"]==store_name
                    && p["remaining"].as_u64().is_some_and(|n|n>=peak)
                    && p["inodes"].as_u64().and_then(|n|n.checked_sub(p["inode_consumed"].as_u64()?)).is_some_and(|n|n>=inodes)) {
                candidates.insert(key.to_owned(),value["original"].clone());
            }
            count=count.checked_add(1).ok_or("capacity_overflow")?;
            need(count<=integer(&self.policy["max_owners"])?,"capacity_owner_limit")?;
            if ["consuming","recovery_held"].contains(&text(&value["state"])?)
                && value["transfer"]["store"]==store_name {
                need(value["transfer"].get("logical").is_some(),"capacity_native_usage_required")?;
                rows.insert(key.to_owned(),json!({"original":value["original"],
                    "state":value["state"],"transfer":value["transfer"],"admission":self.admission_receipt(&value["original"])?}));
            }
        }
        // The common mount gate permits only one unfinished physical transfer
        // for a particular native store. Contradiction cannot be selected away.
        need(rows.len()<=1,"capacity_multiple_native_transfers")?;
        Ok(json!({"pending":rows.into_values().collect::<Vec<_>>(),
            "completion_original":candidates.into_values().next().unwrap_or(Value::Null)}))
    }
    /// Root policy custody is independently verified, not inferred from a
    /// ledger's self-declared hash. Used by stopped-cohort migration mediation.
    pub fn policy_reference(&self)->Result<Value> {
        self.check()?;Ok(self.protected.as_ref().ok_or("capacity_root_qualification_required")?.reference())
    }
    pub fn qualification(&self)->Result<Value> {self.check()?;Ok(self.policy["qualification"].clone())}
    pub fn qualified_legacy(&self)->Result<Value> {self.check()?;Ok(self.policy.get("legacy").cloned().unwrap_or(Value::Null))}
    pub fn installation_binding(&self)->Result<Value> {
        self.check()?;Ok(json!({"host":self.policy["host"],"broker":self.policy["broker"]}))
    }
    pub fn qualified_image_limit(&self,store:&str)->Result<Value> {
        self.check()?;Ok(self.store(&json!(store))?.get("image_limit_bytes").cloned().unwrap_or(Value::Null))
    }

    /// Immutable source-qualified bounds, before an original entry exists.
    pub fn qualified_profile(&self,name:&str)->Result<Value> {
        self.check()?;
        self.policy["profiles"].as_array().ok_or("capacity_profiles")?.iter()
            .find(|p|p["name"]==name).cloned().ok_or("capacity_profile".into())
    }
    pub fn qualified_allocation_owner(&self,store:&str)->Result<Value> {
        self.check()?;let (uid,gid)=allocation_owner(self.store(&json!(store))?)?;
        Ok(json!({"uid":uid,"gid":gid}))
    }
    pub fn qualified_limits(&self,store:&str)->Result<Value> {
        self.check()?;Ok(self.store(&json!(store))?["limits"].clone())
    }
    pub fn profile(&self,binding:&Value)->Result<Value> {
        let (_,entry)=self.get(binding)?;let name=&entry.value()?["profile"];
        self.policy["profiles"].as_array().ok_or("capacity_profiles")?.iter()
            .find(|p|p["name"]==*name).cloned().ok_or("capacity_profile".into())
    }
    /// Immutable acknowledgement binding. Consumption/reconciliation does not
    /// replace the original admission floors, owner, allocation inodes or bounds.
    /// This is not a grant: each write still checks the current ledger state.
    pub fn admission_receipt(&self,binding:&Value)->Result<Value> {
        let (key,entry)=self.get(binding)?;let v=entry.value()?;
        need(["admitted","consuming","recovery_held","retired"].contains(&text(&v["state"])?),"capacity_not_admitted")?;
        let parts=v["parts"].as_array().ok_or("capacity_parts")?.iter().map(|p|{
            let mut value=json!({"store":p["store"],"bytes":p["bytes"],"slots":p["slots"],"inodes":p["inodes"],
                "extent_identity":p["identity"],"inode_identities":p["inode_identities"]});
            if let Some(bound)=p.get("database_growth_bytes"){value["database_growth_bytes"]=bound.clone();}
            value
        }).collect::<Vec<_>>();
        Ok(json!({"schema":"climax.completion-admission/1","key":key,"original":binding,
            "policy_sha256":v["policy_sha256"],"profile":v["profile"],"native_binding":v["native_binding"],"parts":parts}))
    }
    /// Caller supplies freshly authenticated native logical usage, not a request
    /// estimate. Qualified limits and existing exclusive commitments are checked
    /// before the new original consumes slots. Physical allocation follows.
    pub fn begin(&self,binding:&Value,profile:&str,usage:&Value)->Result<Value> {
        self.check()?;let key=original(binding)?;
        need(binding["host"]==self.policy["host"] && binding["broker"]==self.policy["broker"]
            && rustix::process::geteuid().as_raw()==self.uid()?,"capacity_original_owner")?;
        let target=self.ledger.join(format!("{key}.entry"));
        match fs::symlink_metadata(&target) {
            Ok(_)=>{let (_,entry)=self.get(binding)?;need(entry.value()?["profile"]==profile,"capacity_profile_conflict")?;
                entry.sync_current()?;return Ok(entry.value()?.clone());},
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),Err(e)=>return Err(err(e)),
        }
        for store in self.policy["stores"].as_array().ok_or("capacity_stores")? {
            need(!in_publication_gap(store)?,"capacity_migration_path_publication")?;
        }
        let profile=self.policy["profiles"].as_array().ok_or("capacity_profiles")?.iter().find(|p|p["name"]==profile).ok_or("capacity_profile")?;
        need(profile["route"]==binding["route"],"capacity_route")?;
        if self.policy.get("legacy").is_some() && ["ordinary","admin"].contains(&text(&binding["route"])?) {
            self.native_usage()?.check_legacy_write(self,"admit",&usage["broker"],&usage["broker"])?;
        }
        let parts=self.admission_headroom(profile,usage)?;
        self.database_admission(profile,None)?;
        self.available_for(profile)?;
        let v=json!({"schema":ENTRY,"key":key,"original":binding,"policy_sha256":self.policy_digest,"profile":profile["name"],
            "state":"intent","parts":parts,"native_binding":usage,"transfer":null,"retirement":null,"reconciliation":null,"image_consumed":0,"rearm":null,"allocation_binding":usage});
        // Old partial preparations are evidence, never silently adopted or
        // overwritten. New intents remain anonymous until both allocated slots
        // and the first complete record are durable, then link without replace.
        let preparing=self.ledger.join(format!(".preparing-{key}.entry"));
        match fs::symlink_metadata(&preparing) {
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),
            _=>return Err("capacity_original_preparation_recovery_required".into()),
        }
        let journal=Journal::create_atomic(&target,self.uid()?,v.clone())?;
        journal.check()?;
        let parent=File::open(&self.ledger).map_err(err)?;
        #[cfg(test)] crate::capacity_extent::edge(&target,"intent.named")?;
        parent.sync_all().map_err(err)?;
        #[cfg(test)] crate::capacity_extent::edge(&target,"intent.directory_durable")?;
        self.check()?;Ok(v)
    }
    /// Independently called by each native owner under the same global lease.
    /// A partial multi-mount intent stays discoverable and blocks new admission.
    pub fn allocate_part(&self,binding:&Value,name:&str)->Result<Value> {
        let (key,mut entry)=self.get(binding)?;let mut v=entry.value()?.clone();
        need(v["state"]=="intent" || v["state"]=="allocated","capacity_allocation_state")?;
        let index=v["parts"].as_array().ok_or("capacity_parts")?.iter().position(|p|p["store"]==name).ok_or("capacity_part")?;
        let store=self.store(&v["parts"][index]["store"])?;
        let (uid,gid)=allocation_authority(store)?;
        let p=self.extent_path(&key,&v["parts"][index])?;
        let extent=if v["parts"][index]["identity"].is_null() {
            let e=if store.get("allocation_owner").is_some(){Extent::create_empty_as(&p,uid,gid)?}else{Extent::create_empty(&p,uid)?};v["parts"][index]["identity"]=e.identity();entry.publish(v.clone())?;e
        } else {Extent::open(&p,uid,&v["parts"][index]["identity"])?};
        extent.reserve(integer(&v["parts"][index]["remaining"])?)?;
        for slot in 0..integer(&v["parts"][index]["inodes"])? as usize {
            let path=self.inode_path(&key,&v["parts"][index],slot)?;
            if v["parts"][index]["inode_identities"][slot].is_null() {
                let spare=if store.get("allocation_owner").is_some(){crate::capacity_extent::SpareInode::create_as(&path,uid,gid)?}
                    else{crate::capacity_extent::SpareInode::create(&path,uid)?};
                v["parts"][index]["inode_identities"][slot]=spare.identity();entry.publish(v.clone())?;
            } else {crate::capacity_extent::SpareInode::open(&path,uid,&v["parts"][index]["inode_identities"][slot])?;}
        }
        self.protected_margin()?;
        let complete=v["parts"].as_array().ok_or("capacity_parts")?.iter().all(|part| {
            if part["identity"].is_null() || part["inode_identities"].as_array().is_none_or(|ids|ids.iter().any(Value::is_null)) {return false;}
            self.extent_path(&key,part).ok().and_then(|p|fs::symlink_metadata(p).ok()).is_some_and(|m|
                part["remaining"].as_u64()==Some(m.len()) && m.blocks().checked_mul(512).is_some_and(|n|n>=m.len()))
        });
        if complete {v["state"]=json!("allocated");entry.publish(v.clone())?;}
        self.verify(&key,&v)?;self.check()?;Ok(v)
    }
    /// Call before T0/T1/start publication, after all native reservation peers
    /// have authenticated the same original and the actual logical usage/floors.
    pub fn admit(&self,binding:&Value,native_binding:&Value)->Result<Value> {
        let (key,mut entry)=self.get(binding)?;let mut v=entry.value()?.clone();
        if v["state"]=="admitted" {
            need(v["native_binding"]==*native_binding,"capacity_native_binding_changed")?;return Ok(v);
        }
        need(v["state"]=="allocated","capacity_allocation_incomplete")?;
        if self.policy.get("legacy").is_some() && ["ordinary","admin"].contains(&text(&binding["route"])?) {
            self.native_usage()?.check_legacy_write(self,"admit",&native_binding["broker"],&native_binding["broker"])?;
        }
        self.verify(&key,&v)?;self.revalidate_admission(&v,native_binding)?;
        self.database_admission(&self.qualified_profile(text(&v["profile"])?)?,Some(&key))?;
        self.protected_margin()?;
        // An interrupted allocation can outlive other originals' completions.
        // Keep the initial allocation proof, and bind the first admission once
        // to freshly authenticated current usage without allocating extra credit.
        v["native_binding"]=native_binding.clone();v["state"]=json!("admitted");
        entry.publish(v.clone())?;self.check()?;Ok(v)
    }

    /// Snapshot under the Book's existing writer gate. A released extent
    /// still belongs to its original journal and occupies one owner slot.
    fn owner_occupancy(&self) -> Result<Value> {
        self.check()?;
        let limit = integer(&self.policy["max_owners"])?;
        let mut occupied = 0u64;
        let mut retired = 0u64;
        // Index checked part names under the held gate, without rereading a
        // 128 KiB journal for every spare inode in the reverse inventory.
        let mut allocations = std::collections::BTreeMap::<String, std::collections::BTreeMap<String, (bool, u64)>>::new();
        for file in fs::read_dir(&self.ledger).map_err(err)? {
            let name = file.map_err(err)?.file_name();
            let name = name.to_str().ok_or("capacity_unknown_ledger")?;
            if name == "writer.lock" { continue; }
            let key = name.strip_suffix(".entry").ok_or("capacity_unknown_ledger")?;
            need(key.len() == 64 && key.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "capacity_unknown_ledger")?;
            occupied += 1;
            need(occupied <= limit, "capacity_owner_limit")?;
            let journal = self.entry(key)?;
            let entry = journal.value()?;
            self.verify(key, entry)?;
            for part in entry["parts"].as_array().ok_or("capacity_parts")? {
                allocations.entry(text(&part["store"])?.to_owned()).or_default().insert(
                    key.to_owned(), (!part["identity"].is_null(), integer(&part["inodes"])?));
            }
            if entry["state"] == "retired" {
                let proof = &entry["retirement"];
                need(proof["original"] == entry["original"] && entry["transfer"].is_null() && entry["rearm"].is_null(),
                    "capacity_retirement_incomplete")?;
                if proof["schema"] == "climax.migration-capacity-retirement/1" {
                    need(entry["original"]["route"] == "migration", "capacity_retirement_incomplete")?;
                    keys(proof, &["schema","original","completion","native_receipt_sha256"])?;
                    climax_contracts::schema::validate(&proof["native_receipt_sha256"], "digest")?;
                    let completion = installer::reference(&proof["completion"], "climax.broker-storage-migration-result/1")?;
                    need(completion.value()["transaction_id"] == entry["original"]["operation_id"]
                        && completion.value()["native_receipt_sha256"] == proof["native_receipt_sha256"],
                        "capacity_migration_completion_changed")?;
                } else {
                    Self::check_settlement_proof(&entry["original"], proof)?;
                }
                retired += 1;
            } else {
                need(entry["retirement"].is_null(), "capacity_retirement_state")?;
            }
        }
        // verify() checked each recorded part and all of its named inode
        // slots. Reject files that did not belong to any such checked part.
        for store in self.policy["stores"].as_array().ok_or("capacity_stores")? {
            let owners = allocations.get(text(&store["name"])?);
            for file in fs::read_dir(text(&store["directory"])?).map_err(err)? {
                let name = file.map_err(err)?.file_name();
                let (key, suffix) = name.to_str().and_then(|s| s.split_once('.')).ok_or("capacity_unknown_extent")?;
                let &(has_extent, slots) = owners.and_then(|entries| entries.get(key)).ok_or("capacity_unknown_extent")?;
                if suffix == "extent" {
                    need(has_extent, "capacity_unknown_extent")?;
                } else {
                    let slot = suffix.strip_prefix("inode-").and_then(|s| s.parse::<u64>().ok()).ok_or("capacity_unknown_extent")?;
                    need(slot < slots && suffix == format!("inode-{slot}"), "capacity_unknown_extent")?;
                }
            }
        }
        self.check()?;
        Ok(json!({"owner_limit":limit, "occupied_owner_slots":occupied,
            "available_owner_slots":limit - occupied, "retired_owner_slots":retired}))
    }

    fn admission_headroom(&self,profile:&Value,usage:&Value)->Result<Vec<Value>> {
        let mut obligations=serde_json::Map::new();let mut count=0;let mut image_obligations=0u64;
        for entry in fs::read_dir(&self.ledger).map_err(err)? {
            let entry=entry.map_err(err)?;let name=entry.file_name();let name=name.to_str().ok_or("capacity_unknown_ledger")?;
            if name=="writer.lock" {continue;}
            let key=name.strip_suffix(".entry").ok_or("capacity_unknown_ledger")?;
            need(key.len()==64 && key.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),"capacity_unknown_ledger")?;
            let record=self.entry(key)?;let v=record.value()?;self.verify(key,v)?;count+=1;
            need(["allocated","admitted","retired"].contains(&text(&v["state"])?) && v["rearm"].is_null(),"capacity_reconciliation_required")?;
            if v["state"]=="retired" {continue;}
            image_obligations=image_obligations.checked_add(self.remaining_image(v)?).ok_or("capacity_overflow")?;
            for part in v["parts"].as_array().ok_or("capacity_parts")? {
                let row=obligations.entry(text(&part["store"])?.to_owned()).or_insert(json!({"events":0,"attempts":0,"exchanges":0}));
                for field in ["events","attempts","exchanges"] {row[field]=json!(integer(&row[field])?.checked_add(maintenance_extension::slots(part,field)?.checked_sub(integer(&part["consumed_slots"][field])?).ok_or("capacity_logical_credit_changed")?).ok_or("capacity_overflow")?);}
            }
        }
        for store in self.policy["stores"].as_array().ok_or("capacity_stores")? {
            for file in fs::read_dir(text(&store["directory"])?).map_err(err)? {
                let file=file.map_err(err)?;let name=file.file_name();let name=name.to_str().ok_or("capacity_unknown_extent")?;
                let (key,suffix)=name.split_once('.').ok_or("capacity_unknown_extent")?;
                need(key.len()==64 && key.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),"capacity_unknown_extent")?;
                let entry=self.entry(key)?;self.verify(key,entry.value()?)?;
                let part=entry.value()?["parts"].as_array().ok_or("capacity_parts")?.iter().find(|p|p["store"]==store["name"]).ok_or("capacity_unknown_extent")?;
                let expected=if suffix=="extent" {&part["identity"]} else {
                    let index=suffix.strip_prefix("inode-").ok_or("capacity_unknown_extent")?.parse::<usize>().map_err(err)?;
                    need(suffix==format!("inode-{index}"),"capacity_unknown_extent")?;
                    Self::active_inodes(part)?.get(index).ok_or("capacity_unknown_extent")?
                };
                need(*expected==Identity::of(&fs::symlink_metadata(file.path()).map_err(err)?).value(),"capacity_unknown_extent")?;
            }
        }
        need(count<integer(&self.policy["max_owners"] )?,"capacity_owner_limit")?;
        let bounds=profile["parts"].as_array().ok_or("capacity_parts")?;
        let image_growth=integer(&profile["image_growth_bytes"])?;
        let uses_broker=bounds.iter().any(|part|part["store"]=="broker") || image_growth>0;
        if let Some(store)=self.policy["stores"].as_array().ok_or("capacity_stores")?.iter()
            .find(|s|uses_broker && s["name"]=="broker" && s.get("image_limit_bytes").is_some()) {
            validate_usage(&usage["broker"],store)?;
            let needed=integer(&usage["broker"]["head_bytes"])?.checked_add(image_obligations)
                .and_then(|n|n.checked_add(image_growth)).ok_or("capacity_overflow")?;
            need(needed<=integer(&store["image_limit_bytes"])?,"capacity_image_headroom")?;
        }
        let mut parts=Vec::new();
        for bound in bounds {
            let name=text(&bound["store"])?;
            validate_usage(&usage[name],self.store(&bound["store"])?)?;
            for field in ["events","attempts","exchanges"] {
                let committed=obligations.get(name).map(|v|integer(&v[field])).transpose()?.unwrap_or(0);
                let needed=integer(&usage[name]["used"][field])?.checked_add(committed).and_then(|n|n.checked_add(integer(&bound["slots"][field]).ok()?)).ok_or("capacity_overflow")?;
                need(needed<=integer(&usage[name]["limits"][field])?,"capacity_logical_limit")?;
            }
            parts.push(json!({"store":bound["store"],"bytes":bound["bytes"],"slots":bound["slots"],"inodes":bound["inodes"],"identity":null,"remaining":bound["bytes"],"consumed":0,
                "inode_identities":vec![Value::Null;integer(&bound["inodes"])? as usize],"inode_consumed":0,"inode_generation":0,"inode_current":null,"released":false,
                "consumed_slots":{"events":0,"attempts":0,"exchanges":0}}));
            if let Some(bytes)=bound.get("database_growth_bytes") {
                let part=parts.last_mut().ok_or("capacity_part")?;
                part["database_growth_bytes"]=bytes.clone();part["database_consumed"]=json!(0);
            }
        }
        Ok(parts)
    }

    fn revalidate_admission(&self,own:&Value,usage:&Value)->Result<()> {
        need(usage.as_object().ok_or("capacity_native_usage")?.keys().eq(
            own["allocation_binding"].as_object().ok_or("capacity_native_usage")?.keys()),
            "capacity_native_binding_changed")?;
        let mut obligations=serde_json::Map::new();let mut images=0u64;
        for file in fs::read_dir(&self.ledger).map_err(err)? {
            let file=file.map_err(err)?;let name=file.file_name();let name=name.to_str().ok_or("capacity_unknown_ledger")?;
            if name=="writer.lock"{continue;}
            let key=name.strip_suffix(".entry").ok_or("capacity_unknown_ledger")?;
            let record=self.entry(key)?;let v=record.value()?;self.verify(key,v)?;
            need(["allocated","admitted","retired"].contains(&text(&v["state"])?) && v["rearm"].is_null(),
                "capacity_reconciliation_required")?;
            if v["state"]=="retired"{continue;}
            images=images.checked_add(self.remaining_image(v)?).ok_or("capacity_overflow")?;
            for part in v["parts"].as_array().ok_or("capacity_parts")? {
                let row=obligations.entry(text(&part["store"])?.to_owned()).or_insert(json!({"events":0,"attempts":0,"exchanges":0}));
                for field in ["events","attempts","exchanges"] {
                    let remaining=maintenance_extension::slots(part,field)?.checked_sub(integer(&part["consumed_slots"][field])?)
                        .ok_or("capacity_logical_credit_changed")?;
                    row[field]=json!(integer(&row[field])?.checked_add(remaining).ok_or("capacity_overflow")?);
                }
            }
        }
        for part in own["parts"].as_array().ok_or("capacity_parts")? {
            let name=text(&part["store"])?;let store=self.store(&part["store"])?;
            let current=&usage[name];validate_usage(current,store)?;
            for field in ["events","attempts","exchanges"] {
                let used=integer(&current["used"][field])?;
                need(used>=integer(&own["allocation_binding"][name]["used"][field])?,"capacity_native_usage_regressed")?;
                let needed=used.checked_add(integer(&obligations[name][field])?).ok_or("capacity_overflow")?;
                need(needed<=integer(&store["limits"][field])?,"capacity_logical_limit")?;
            }
            if let Some(limit)=store.get("image_limit_bytes") {
                need(integer(&current["head_bytes"])?.checked_add(images)
                    .is_some_and(|n|n<=limit.as_u64().unwrap_or(0)),"capacity_image_headroom")?;
            }
        }
        Ok(())
    }

    /// Bind a native store method's actual owner and directory to its qualified
    /// allocation domain before any reserve is transferred to that method.
    pub fn verify_native_store(&self,binding:&Value,domain:&str,data:&Path,owner:&Value)->Result<()> {
        let (_,entry)=self.get(binding)?;let v=entry.value()?;
        need(v["parts"].as_array().ok_or("capacity_parts")?.iter().any(|p|p["store"]==domain),"capacity_part")?;
        let store=self.store(&json!(domain))?;
        need(selected_data(store)?==data && fs::canonicalize(data).map_err(err)?==data
            && (if domain=="broker" {&binding["broker"]} else {&binding["native_owner"]})==owner,"capacity_native_store_binding")?;
        self.check()
    }
    /// The selected migration profile has exactly one floor accounting domain.
    /// A directory-only inspection reserve may never pay for floor-file bytes.
    pub fn verify_migration_floor_domain(&self,binding:&Value,state:&Path,domain:&str)->Result<()> {
        need(binding["route"]=="migration","capacity_route")?;
        let profile=self.profile(binding)?;
        let shared=profile["parts"].as_array().ok_or("capacity_parts")?.iter().any(|p|p["store"]=="broker");
        let inspection=self.store(&json!("inspection"))?;
        need(selected_data(inspection)?==state,"migration_floor_capacity_required")?;
        if shared {
            need(domain=="broker" && inspection["directory_only"]==true,"migration_floor_capacity_overlap")?;
            let files=auxiliary_files(self.store(&json!("broker"))?)?;
            for name in ["broker-floor.json","broker-floor.pending"] {
                need(files.iter().any(|(p,_)|*p==state.join(name)),"migration_floor_capacity_required")?;
            }
        } else {
            need(domain=="inspection" && inspection.get("directory_only").is_none()
                && ["broker-floor.json","broker-floor.pending"].iter().all(|name|
                    inspection["files"].as_array().is_some_and(|rows|rows.iter().any(|row|row==*name))),
                "migration_floor_capacity_required")?;
        }
        self.check()
    }
    fn physical_usage(&self,store:&Value)->Result<u64> {integer(&self.physical_inventory(store)?["bytes"])}
    fn physical_inventory(&self,store:&Value)->Result<Value> {
        self.check()?;let root=selected_data(store)?;let data_uid=fs::metadata(&root).map_err(err)?.uid() as u64;let mut total=0u64;
        let mut inventory=std::collections::BTreeMap::new();
        let mut record=|path:&Path,m:&fs::Metadata| {
            inventory.insert(path.to_path_buf(),json!({"identity":Identity::of(m).value(),"bytes":m.len(),"blocks":m.blocks(),"links":m.nlink()}));
        };
        let mut directories=std::collections::BTreeSet::from([root.clone()]);
        for name in store["files"].as_array().ok_or("capacity_files")? {
            let path=root.join(text(name)?);
            directories.insert(path.parent().ok_or("capacity_path")?.to_path_buf());
            match fs::symlink_metadata(&path) {
                Ok(m)=>{
                    need(m.is_file() && !m.file_type().is_symlink() && m.nlink()==1
                        && [data_uid,integer(&store["identity"]["uid"])?].contains(&(m.uid() as u64)) && m.mode()&0o022==0
                        && m.dev()==integer(&store["mount"]["device"] )?,"capacity_native_file_custody")?;
                    record(&path,&m);
                    total=total.checked_add(m.blocks().checked_mul(512).ok_or("capacity_overflow")?).ok_or("capacity_overflow")?;
                },
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),Err(e)=>return Err(err(e)),
            }
        }
        let mut auxiliary_directories=std::collections::BTreeMap::new();
        for (path,pin) in auxiliary_files(store)? {
            let parent=path.parent().ok_or("capacity_auxiliary_path")?.to_path_buf();
            auxiliary_directories.insert(parent.clone(),pin["parent_identity"].clone());
            directories.insert(parent);
            match fs::symlink_metadata(&path) {
                Ok(m)=>{
                    need(m.is_file() && !m.file_type().is_symlink() && m.nlink()==1
                        && m.uid() as u64==integer(&pin["uid"])? && m.gid() as u64==integer(&pin["gid"])?
                        && m.mode() as u64==integer(&pin["mode"])? && m.dev()==integer(&store["mount"]["device"])?,
                        "capacity_auxiliary_file_custody")?;
                    record(&path,&m);
                    total=total.checked_add(m.blocks().checked_mul(512).ok_or("capacity_overflow")?).ok_or("capacity_overflow")?;
                },Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),Err(e)=>return Err(err(e)),
            }
        }
        for directory in directories {
            let m=fs::symlink_metadata(&directory).map_err(err)?;
            if let Some(pin)=auxiliary_directories.get(&directory) {
                need(Identity::of(&m).value()==*pin,"capacity_auxiliary_parent_changed")?;
            } else {need(m.uid() as u64==data_uid,"capacity_native_directory_custody")?;}
            need(m.is_dir() && !m.file_type().is_symlink() && fs::canonicalize(&directory).map_err(err)?==directory
                && m.mode()&0o022==0
                && m.dev()==integer(&store["mount"]["device"])?,"capacity_native_directory_custody")?;
            record(&directory,&m);
            total=total.checked_add(m.blocks().checked_mul(512).ok_or("capacity_overflow")?).ok_or("capacity_overflow")?;
        }
        Ok(json!({"bytes":total,"inodes":inventory.len(),"sha256":raw_digest(&canonical(&serde_json::to_value(inventory).map_err(err)?)?)}))
    }
    fn uncommitted_preparation(&self,name:&str)->Result<bool> {
        let Some(key)=name.strip_prefix(".preparing-").and_then(|n|n.strip_suffix(".entry")) else {return Ok(false)};
        need(key.len()==64 && key.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),
            "capacity_unknown_ledger")?;
        let m=fs::symlink_metadata(self.ledger.join(name)).map_err(err)?;
        need(m.is_file() && !m.file_type().is_symlink() && m.nlink()==1
            && m.uid()==self.uid()? && m.mode()&0o7777==0o600
            && m.len()<=(2*crate::capacity_extent::SLOT) as u64,"capacity_unknown_ledger")?;
        Ok(true)
    }
    fn no_uncertain_transfer(&self,store:&Value,except:&str)->Result<()> {
        for entry in fs::read_dir(&self.ledger).map_err(err)? {
            let entry=entry.map_err(err)?;let name=entry.file_name();let name=name.to_str().ok_or("capacity_unknown_ledger")?;
            if name=="writer.lock" {continue;}
            if self.uncommitted_preparation(name)? {continue;}
            let key=name.strip_suffix(".entry").ok_or("capacity_unknown_ledger")?;
            if key==except {continue;}
            let record=self.entry(key)?;let v=record.value()?;self.verify_other_for_completion(key,v)?;
            if v["state"]=="consuming" || v["state"]=="recovery_held" {
                let other=self.store(&v["transfer"]["store"])?;
                need(other["mount"]["device"]!=store["mount"]["device"],"capacity_mount_recovery_required")?;
            }
        }
        Ok(())
    }
    fn part_extent(&self,key:&str,part:&Value)->Result<Extent> {
        let store=self.store(&part["store"])?;let (uid,_)=allocation_authority(store)?;
        Extent::open(&self.extent_path(key,part)?,uid,&part["identity"])
    }
    /// The closure includes native commit, its external floor and checkpoint.
    /// Any error/panic/lost reply leaves durable consuming evidence. The caller
    /// must report uncertainty and reconcile this ORIGINAL native owner.
    pub fn write<T>(&self,binding:&Value,store_name:&str,peak:u64,write:impl FnOnce()->Result<T>)->Result<T> {
        self.write_with_inodes(binding,store_name,peak,0,write)
    }
    /// Charge a finite number of future native inode creations to this original.
    /// Reclaimed native inodes do not restore credit. The qualified profile must
    /// cover every remaining floor/WAL/EOF/recovery write, including failures.
    pub fn write_with_inodes<T>(&self,binding:&Value,store_name:&str,peak:u64,inodes:u64,write:impl FnOnce()->Result<T>)->Result<T> {
        self.write_bound(binding,store_name,peak,inodes,None,write)
    }
    /// Bind an interrupted storage write to its exact native transition. A
    /// later phase of the same original may not consume this transfer's credit.
    /// This digest is supplied and checked by the native owner, never a client.
    pub fn write_bound<T>(&self,binding:&Value,store_name:&str,peak:u64,inodes:u64,
        write_digest:Option<&str>,write:impl FnOnce()->Result<T>)->Result<T> {
        let mut transfer=self.start_transfer(binding,store_name,peak,inodes,write_digest,None)?;
        let result=write()?;
        self.settle_transfer(&transfer.key,&mut transfer.entry,transfer.index,&transfer.extent,None)?;Ok(result)
    }
    /// Move the gate into a native commit guard. The caller authenticates the
    /// original operation and exact transition before releasing its own credit.
    pub fn start_write(self,binding:&Value,store_name:&str,peak:u64,inodes:u64,
        write_digest:Option<&str>)->Result<CompletionWrite> {
        let transfer=self.start_transfer(binding,store_name,peak,inodes,write_digest,None)?;
        Ok(CompletionWrite{book:self,transfer})
    }

    /// Native producers supply actual before/after floor-bound logical counts.
    /// Charge only this original's remaining slots; all other accepted originals
    /// retain their exclusive completion counts. The root mediation layer also
    /// verifies these floors against the independently protected native files.
    pub fn start_accounted_write(self,binding:&Value,store_name:&str,peak:u64,inodes:u64,
        write_digest:&str,before:&Value,after:&Value)->Result<CompletionWrite> {
        let logical=self.logical_transfer(binding,store_name,before,after)?;
        let transfer=self.start_transfer(binding,store_name,peak,inodes,Some(write_digest),Some(logical))?;
        Ok(CompletionWrite{book:self,transfer})
    }
    fn logical_transfer(&self,binding:&Value,store_name:&str,before:&Value,after:&Value)->Result<Value> {
        self.logical_transfer_kind(binding,store_name,before,after,false)
    }
    fn logical_transfer_kind(&self,binding:&Value,store_name:&str,before:&Value,after:&Value,storage:bool)->Result<Value> {
        if storage {need(before==after && ["ordinary","admin"].contains(&text(&binding["route"])?),"capacity_storage_transition")?;}
        let (key,entry)=self.get(binding)?;let own=entry.value()?;
        let part=own["parts"].as_array().ok_or("capacity_parts")?.iter().find(|p|p["store"]==store_name).ok_or("capacity_part")?;
        let store=self.store(&json!(store_name))?;
        let charge=logical_charge(before,after,store,binding["route"]=="maintenance" || storage)?;
        let image_growth=image_charge(before,after,store)?;
        let mut image_obligations=0u64;
        let mut obligations=json!({"events":0,"attempts":0,"exchanges":0});
        for file in fs::read_dir(&self.ledger).map_err(err)? {
            let file=file.map_err(err)?;let name=file.file_name();let name=name.to_str().ok_or("capacity_unknown_ledger")?;
            if name=="writer.lock" {continue;}
            if self.uncommitted_preparation(name)? {continue;}
            let other=name.strip_suffix(".entry").ok_or("capacity_unknown_ledger")?;
            let record=self.entry(other)?;let value=record.value()?;self.verify_other_for_completion(other,value)?;
            if other==key || value["state"]=="retired" {continue;}
            image_obligations=image_obligations.checked_add(self.remaining_image(value)?).ok_or("capacity_overflow")?;
            for p in value["parts"].as_array().ok_or("capacity_parts")?.iter().filter(|p|p["store"]==store_name) {
                for field in ["events","attempts","exchanges"] {
                    let unused=maintenance_extension::slots(p,field)?.checked_sub(integer(&p["consumed_slots"][field])?).ok_or("capacity_logical_credit_changed")?;
                    obligations[field]=json!(integer(&obligations[field])?.checked_add(unused).ok_or("capacity_overflow")?);
                }
            }
        }
        for field in ["events","attempts","exchanges"] {
            need(store["bounded_execution"]==true ||
                integer(&before["used"][field])?>=integer(&own["native_binding"][store_name]["used"][field])?,
                "capacity_native_usage_regressed")?;
            let remaining=maintenance_extension::slots(part,field)?.checked_sub(integer(&part["consumed_slots"][field])?).ok_or("capacity_logical_credit_changed")?;
            let retained=remaining.checked_sub(integer(&charge[field])?).ok_or("capacity_completion_slots_exhausted")?;
            let needed=integer(&after["used"][field])?.checked_add(retained)
                .and_then(|n|n.checked_add(integer(&obligations[field]).ok()?)).ok_or("capacity_overflow")?;
            need(needed<=integer(&store["limits"][field])?,"capacity_logical_limit")?;
        }
        if let Some(limit)=store.get("image_limit_bytes") {
            let retained=self.remaining_image(own)?.checked_sub(image_growth).ok_or("capacity_completion_image_exhausted")?;
            let needed=integer(&after["head_bytes"])?.checked_add(retained)
                .and_then(|n|n.checked_add(image_obligations)).ok_or("capacity_overflow")?;
            need(needed<=integer(limit)?,"capacity_image_headroom")?;
        }
        let mut logical=json!({"before":before,"after":after,"charge":charge,"image_growth_bytes":image_growth});
        if storage {logical["storage_only"]=json!(true);}
        Ok(logical)
    }

    /// Read-only admission check while the same Book gate is held. The runtime
    /// mediator can report a safe refusal here; failures after start are uncertain.
    pub fn check_accounted_write(&self,binding:&Value,store_name:&str,peak:u64,inodes:u64,
        write_digest:&str,before:&Value,after:&Value)->Result<()> {
        climax_contracts::schema::validate(&json!(write_digest),"digest")?;
        self.logical_transfer(binding,store_name,before,after)?;
        self.ready_transfer(binding,store_name,peak,inodes)?;
        Ok(())
    }
    fn ready_transfer(&self,binding:&Value,store_name:&str,peak:u64,inodes:u64)->Result<ReadyTransfer> {
        let (key,entry)=self.get(binding)?;let value=entry.value()?.clone();
        need(value["state"]=="admitted" && value["rearm"].is_null(),"capacity_write_recovery_required")?;
        let index=value["parts"].as_array().ok_or("capacity_parts")?.iter().position(|p|p["store"]==store_name).ok_or("capacity_part")?;
        let part=&value["parts"][index];let store=self.store(&part["store"])?;
        for s in self.policy["stores"].as_array().ok_or("capacity_stores")? {
            need(!in_publication_gap(s)?,"capacity_migration_path_publication")?;
        }
        self.no_uncertain_transfer(store,&key)?;
        if self.policy.get("legacy").is_some() {
            let usage=self.native_usage()?.retained_for_recovery(self)?;
            self.native_usage()?.check_legacy_write(self,"storage",&usage[store_name],&usage[store_name])?;
        }
        let remaining=integer(&part["remaining"])?;
        need(peak>0 && peak<=remaining && peak%integer(&store["mount"]["allocation_unit"])?==0,"capacity_completion_exhausted")?;
        let extent=self.part_extent(&key,part)?;extent.verify(remaining)?;
        let inode_start=integer(&part["inode_consumed"])?;
        need(inode_start.checked_add(inodes).is_some_and(|n|n<=part["inodes"].as_u64().unwrap_or(0)),"capacity_completion_inodes_exhausted")?;
        let before=self.physical_usage(store)?;
        self.database_window(&key,part,peak)?;
        Ok(ReadyTransfer{key,entry,value,index,extent,remaining,inode_start,before})
    }
    fn start_transfer(&self,binding:&Value,store_name:&str,peak:u64,inodes:u64,
        write_digest:Option<&str>,logical:Option<Value>)->Result<Transfer> {
        if let Some(digest)=write_digest {climax_contracts::schema::validate(&json!(digest),"digest")?;}
        let ReadyTransfer{key,mut entry,value:mut v,index,extent,remaining,inode_start,before}=
            self.ready_transfer(binding,store_name,peak,inodes)?;
        let database=self.database_window(&key,&v["parts"][index],peak)?;
        v["state"]=json!("consuming");v["transfer"]=json!({"store":store_name,"released":peak,"before_native_allocated":before,
            "before_remaining":remaining,"inode_start":inode_start,"inode_count":inodes,"native_binding":v["native_binding"],"write_digest":write_digest});
        if let Some(logical)=logical {v["transfer"]["logical"]=logical;}
        if let Some(database)=database {v["transfer"]["database"]=database;}
        if self.reuse_inodes(&v,&v["parts"][index])? {
            need(v["transfer"].get("logical").is_some(),"capacity_native_usage_required")?;
            let inventory=self.physical_inventory(self.store(&v["parts"][index]["store"])?)?;
            need(inventory["bytes"]==before,"capacity_native_inventory_changed")?;
            v["transfer"]["before_native_inodes"]=inventory["inodes"].clone();
        }
        entry.publish(v.clone())?;
        extent.transfer(remaining-peak)?;self.consume_inodes(&key,&v,index)?;self.check()?;
        Ok(Transfer{key,entry,index,extent})
    }
    fn settle_transfer(&self,key:&str,entry:&mut Journal,index:usize,extent:&Extent,reconciled:Option<Value>)->Result<()> {
        let mut v=entry.value()?.clone();
        need(v["transfer"].get("settlement").is_none(),"capacity_inode_settlement_required")?;
        let transfer=&v["transfer"];
        let logical_committed=if let (Some(logical),Some(proof))=(transfer.get("logical"),&reconciled) {
            let actual=&proof["floor_sha256"];
            need(*actual==logical["before"]["floor_sha256"] || *actual==logical["after"]["floor_sha256"],
                "capacity_original_write_floor_required")?;
            *actual==logical["after"]["floor_sha256"]
        } else {true};
        let store=self.store(&v["parts"][index]["store"])?;
        let after=self.physical_usage(store)?;
        let database_growth=self.database_charge(&v["parts"][index],transfer,&v["original"])?;
        let growth=after.saturating_sub(integer(&transfer["before_native_allocated"])?);
        need(growth<=integer(&transfer["released"] )?,"capacity_write_exceeded_bound")?;
        let remaining=integer(&transfer["before_remaining"] )?.checked_sub(growth).ok_or("capacity_credit_changed")?;
        if self.reuse_inodes(&v,&v["parts"][index])? {
            self.start_inode_settlement(key,entry,index,remaining,database_growth,logical_committed,reconciled)?;
            return self.resume_inode_settlement(key,entry,index);
        }
        let (length,blocks)=extent.bytes()?;
        need(length<=integer(&transfer["before_remaining"])? && blocks>=length,"capacity_extent_reconciliation_required")?;
        // A crash may precede the shrink, or follow its replenishment. Never
        // shrink during reconciliation before the native proof has succeeded.
        if length>remaining {extent.transfer(remaining)?;}
        else if remaining>0 {extent.reserve(remaining)?;}
        extent.verify(remaining)?;
        // SQLite maintenance can repeatedly grow and shrink the same files.
        // Buy back only this transfer's physical debit under the existing
        // gate, never a database page, logical slot or other owner's credit.
        let remaining=if growth>0 && v["original"]["route"]=="maintenance"
            && transfer.get("database").is_some() {
            self.replenish_maintenance(extent,store,remaining,integer(&transfer["before_remaining"])?)?
        } else {remaining};
        self.consume_inodes(key,&v,index)?;
        v["parts"][index]["inode_consumed"]=json!(integer(&v["transfer"]["inode_start"])?+integer(&v["transfer"]["inode_count"])?);
        self.finish_transfer_record(key,entry,v,index,remaining,database_growth,logical_committed,reconciled)
    }
    fn finish_transfer_record(&self,key:&str,entry:&mut Journal,mut v:Value,index:usize,remaining:u64,
        database_growth:u64,logical_committed:bool,reconciled:Option<Value>)->Result<()> {
        v["parts"][index]["remaining"]=json!(remaining);
        v["parts"][index]["consumed"]=json!(maintenance_extension::total_bytes(&v["parts"][index])?
            .checked_sub(remaining).ok_or("capacity_credit_changed")?);
        if v["parts"][index].get("database_growth_bytes").is_some() {
            v["parts"][index]["database_consumed"]=json!(integer(&v["parts"][index]["database_consumed"])?
                .checked_add(database_growth).ok_or("capacity_overflow")?);
        }
        if let Some(logical)=v["transfer"].get("logical").cloned() {
            if logical_committed {
                v["image_consumed"]=json!(integer(&v["image_consumed"])?
                    .checked_add(integer(&logical["image_growth_bytes"])?).ok_or("capacity_overflow")?);
                for field in ["events","attempts","exchanges"] {
                    v["parts"][index]["consumed_slots"][field]=json!(
                        integer(&v["parts"][index]["consumed_slots"][field])?.checked_add(integer(&logical["charge"][field])?)
                            .ok_or("capacity_overflow")?);
                }
            }
        }
        if let Some(proof)=reconciled {v["reconciliation"]=proof;}
        v["transfer"]=Value::Null;v["state"]=json!("admitted");
        entry.publish(v.clone())?;self.verify(key,&v)?;self.check()
    }
    /// Verification must independently replay the original native floor and
    /// retained owner under its writer lease. This callback cannot resubmit or
    /// replay the original effect. Physical files alone never prove absence.
    pub fn reconcile_write(&self,binding:&Value,verify_native:impl FnOnce(&Value)->Result<Value>)->Result<Value> {
        let (key,mut entry)=self.get(binding)?;let mut v=entry.value()?.clone();
        need(v["state"]=="consuming" || v["state"]=="recovery_held","capacity_no_pending_transfer")?;
        let index=v["parts"].as_array().ok_or("capacity_parts")?.iter().position(|p|p["store"]==v["transfer"]["store"]).ok_or("capacity_part")?;
        let extent=self.part_extent(&key,&v["parts"][index])?;
        v["state"]=json!("recovery_held");entry.publish(v.clone())?;
        let proof=verify_native(&v)?;
        Self::verify_recovery_proof(binding,&proof)?;
        self.settle_transfer(&key,&mut entry,index,&extent,Some(proof))?;Ok(entry.value()?.clone())
    }
    /// Finish storage recovery inside the ORIGINAL interrupted transfer. This
    /// may recover SQLite/WAL/floor publication; it must never rerun an effect.
    /// The native adapter independently authenticates the original floor and
    /// intended bytes before calling, then returns its replay proof afterward.
    /// No new extent, generation, inode credit or owner is admitted here.
    pub fn recover_storage_write<T>(&self,binding:&Value,store_name:&str,
        recover:impl FnOnce(&Value)->Result<(T,Value)>)->Result<T> {
        self.recover_storage_write_bound(binding,store_name,None,recover)
    }
    pub fn recover_storage_write_bound<T>(&self,binding:&Value,store_name:&str,write_digest:Option<&str>,
        recover:impl FnOnce(&Value)->Result<(T,Value)>)->Result<T> {
        if let Some(digest)=write_digest {climax_contracts::schema::validate(&json!(digest),"digest")?;}
        if self.policy.get("legacy").is_some() {
            let usage=self.native_usage()?.retained_for_recovery(self)?;
            self.native_usage()?.check_legacy_write(self,"storage",&usage[store_name],&usage[store_name])?;
        }
        let (key,mut entry)=self.get(binding)?;let mut v=entry.value()?.clone();
        need(v["transfer"]["write_digest"]==json!(write_digest),"capacity_original_write_required")?;
        need(v["transfer"].get("settlement").is_none(),"capacity_inode_settlement_required")?;
        need(v["state"]=="consuming" || v["state"]=="recovery_held","capacity_no_pending_transfer")?;
        need(v["transfer"]["store"]==store_name,"capacity_original_transfer_required")?;
        let index=v["parts"].as_array().ok_or("capacity_parts")?.iter().position(|p|p["store"]==store_name).ok_or("capacity_part")?;
        let store=self.store(&v["parts"][index]["store"])?;
        self.no_uncertain_transfer(store,&key)?;
        let extent=self.part_extent(&key,&v["parts"][index])?;
        let before=integer(&v["transfer"]["before_remaining"])?;
        let released=integer(&v["transfer"]["released"])?;
        let target=before.checked_sub(released).ok_or("capacity_credit_changed")?;
        let (length,blocks)=extent.bytes()?;
        need(target<=length && length<=before && blocks>=length,"capacity_extent_reconciliation_required")?;
        need(self.physical_usage(store)?.saturating_sub(integer(&v["transfer"]["before_native_allocated"])?)
            <=released,"capacity_write_exceeded_bound")?;
        // Persist the same original uncertainty before completing a possibly
        // interrupted shrink. Never release a second transfer's allocation.
        v["state"]=json!("recovery_held");entry.publish(v.clone())?;
        extent.transfer(target)?;self.consume_inodes(&key,&v,index)?;self.check()?;
        let (result,proof)=recover(&v)?;
        Self::verify_recovery_proof(binding,&proof)?;
        self.settle_transfer(&key,&mut entry,index,&extent,Some(proof))?;Ok(result)
    }
    fn verify_recovery_proof(binding:&Value,proof:&Value)->Result<()> {
        keys(proof,&["original","floor_sha256","receipt_sha256","outcome"])?;
        need(proof["original"]==*binding && ["pending","terminal","not_dispatched"].contains(&text(&proof["outcome"])?),"capacity_native_reconciliation")?;
        for field in ["floor_sha256","receipt_sha256"] {climax_contracts::schema::validate(&proof[field],"digest")?;}Ok(())
    }
    pub fn check_settlement_proof(binding:&Value,proof:&Value)->Result<()> {
        if proof["schema"]=="climax.execution-retention/1" {
            keys(proof,&["schema","original","broker_floor_sha256","physical_floor_sha256"])?;
            need(proof["original"]==*binding && ["ordinary","admin"].contains(&text(&binding["route"])?),"capacity_retirement_incomplete")?;
            for field in ["broker_floor_sha256","physical_floor_sha256"] {
                climax_contracts::schema::validate(&proof[field],"digest")?;
            }
            return Ok(());
        }
        keys(proof,&["original","terminal","stdout_eof","stderr_eof","cleanup_complete","floor_published","uncertain","receipts_sha256"])?;
        need(proof["original"]==*binding && proof["uncertain"]==false
            && ["terminal","stdout_eof","stderr_eof","cleanup_complete","floor_published"].iter().all(|n|proof[*n]==true),"capacity_retirement_incomplete")?;
        climax_contracts::schema::validate(&proof["receipts_sha256"],"digest")?;
        Ok(())
    }
    /// All participating native owners must authenticate these facts. A
    /// cancelled/not-dispatched/expired/disconnected status alone is insufficient.
    pub fn retire(&self,binding:&Value,verify_settlement:impl FnOnce()->Result<Value>)->Result<Value> {
        let (_,mut entry)=self.get(binding)?;let mut v=entry.value()?.clone();
        if v["state"]=="retired" {return Ok(v);}
        need(v["state"]=="admitted" && v["rearm"].is_null(),"capacity_retirement_recovery_required")?;
        let proof=verify_settlement()?;
        Self::check_settlement_proof(binding,&proof)?;
        v["retirement"]=proof;v["state"]=json!("retired");entry.publish(v.clone())?;self.check()?;Ok(v)
    }
    /// Only unused slack is reclaimed, through the original extent inode after
    /// the durable retirement transition. Retained DB/output/history is untouched.
    pub fn release_retired_part(&self,binding:&Value,store:&str)->Result<()> {
        let (key,mut entry)=self.get(binding)?;let mut value=entry.value()?.clone();
        need(value["state"]=="retired","capacity_retirement_required")?;
        let index=value["parts"].as_array().ok_or("capacity_parts")?.iter()
            .position(|p|p["store"]==store).ok_or("capacity_part")?;
        let part=&value["parts"][index];
        if part["released"]==true {return self.verify(&key,&value);}
        // A zero observed length after interruption is not a durable release
        // acknowledgement. Complete fsync/unlink first, then publish the marker
        // in this original preallocated journal. Repeated acknowledged release
        // performs no truncate, directory sync or ledger write.
        self.part_extent(&key,part)?.transfer(0)?;
        self.release_inodes(&key,part,integer(&part["inode_consumed"])? as usize,integer(&part["inodes"])? as usize)?;
        value["parts"][index]["released"]=json!(true);entry.publish(value.clone())?;
        self.verify(&key,&value)?;self.check()
    }

    /// Called by the authenticated native broker after publishing physical
    /// completion. The journal remains until every owned extent is durably
    /// gone so an interruption can resume from the released-part proofs.
    pub fn reclaim_completed(&self, binding: &Value, proof: &Value) -> Result<()> {
        self.check()?;
        Self::check_settlement_proof(binding, proof)?;
        need(["ordinary","admin"].contains(&text(&binding["route"])?), "capacity_retirement_required")?;
        let key = original(binding)?;
        need(binding["host"]==self.policy["host"] && binding["broker"]==self.policy["broker"],
            "capacity_original_owner")?;
        let entry_path = self.ledger.join(format!("{key}.entry"));
        match fs::symlink_metadata(&entry_path) {
            Ok(_) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // A crash after unlink can lose the final directory barrier.
                // Reverse inventory also refuses extents without their owner.
                self.owner_occupancy()?;
                File::open(&self.ledger).and_then(|dir|dir.sync_all()).map_err(err)?;
                return Ok(());
            }
            Err(error) => return Err(err(error)),
        }
        let retired = self.retire(binding, || Ok(proof.clone()))?;
        for part in retired["parts"].as_array().ok_or("capacity_parts")? {
            self.release_retired_part(binding, text(&part["store"])?)?;
        }
        let (_, journal) = self.get(binding)?;
        for part in journal.value()?["parts"].as_array().ok_or("capacity_parts")? {
            need(part["released"]==true, "capacity_retirement_incomplete")?;
            let extent = self.extent_path(&key, part)?;
            match fs::remove_file(&extent) {
                Ok(()) => (),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => return Err(err(error)),
            }
            File::open(extent.parent().ok_or("capacity_path")?).and_then(|dir|dir.sync_all()).map_err(err)?;
        }
        self.check()?;
        fs::remove_file(entry_path).map_err(err)?;
        File::open(&self.ledger).and_then(|dir|dir.sync_all()).map_err(err)?;
        self.check()
    }
}

#[cfg(test)]
#[path="completion_capacity_tests.rs"]
mod tests;
