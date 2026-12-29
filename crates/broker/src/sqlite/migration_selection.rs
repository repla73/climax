//! M5 publishes only the exact independently sealed bridge's selected floor.
//! Guard removal, release activation and readiness belong to the root controller.
use super::*;
use climax_ipc::{Result as NativeResult,need,err,uint,production as disk};
use climax_ipc::migration::{MigrationAdmission,ProtectedBridge,ProtectedArchiveManifest};
use climax_contracts::canonical::canonical;
use serde_json::{Value,json};
use std::io::{Read,Seek,SeekFrom};

fn exists(path:&Path)->NativeResult<bool> {
    match fs::symlink_metadata(path) {Ok(_)=>Ok(true),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(err(e))}
}
fn edge(kind:&str,point:&str)->NativeResult<()> {
    #[cfg(test)]
    if std::env::var_os("CLIMAX_CHECKPOINT_ARM").is_some_and(|p|Path::new(&p).is_file()) {
        let stage=format!("selection_{kind}_{point}");
        if std::env::var("CLIMAX_SQLITE_CRASH").as_deref()==Ok(&stage) {
            // Explicit fixture boundary injection, not an OS quota exhaustion
            // measurement. Production builds contain neither hook nor override.
            let failure=match std::env::var("CLIMAX_SQLITE_FAILURE").as_deref() {
                Ok("EIO")=>Some(rustix::io::Errno::IO),Ok("ENOSPC")=>Some(rustix::io::Errno::NOSPC),
                Ok("EDQUOT")=>Some(rustix::io::Errno::DQUOT),_=>None,
            };
            if let Some(code)=failure {return Err(err(std::io::Error::from_raw_os_error(code.raw_os_error())));}
        }
        super::fault(&stage);
    }
    #[cfg(not(test))]
    let _=(kind,point);
    Ok(())
}
fn write_digest(admission:&MigrationAdmission,reference:&Value,kind:&str)->NativeResult<String> {
    Ok(hash(&canonical(&json!({"stage":"M5","kind":kind,"intent":admission.value(),"bridge":reference}))?))
}
fn exact(path:&Path,value:&Value)->NativeResult<bool> {
    if !exists(path)? {return Ok(false);}
    need(disk::load(path)?==*value,"migration_selection_conflict")?;Ok(true)
}
fn sync_selected(path:&Path,value:&Value)->NativeResult<()> {
    need(exact(path,value)?,"migration_selection_incomplete")?;
    let mut file=File::from(rustix::fs::open(path,rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::NOFOLLOW
        |rustix::fs::OFlags::CLOEXEC|rustix::fs::OFlags::NONBLOCK,rustix::fs::Mode::empty()).map_err(err)?);
    let held=file.metadata().map_err(err)?;
    need(held.is_file() && held.nlink()==1 && held.uid()==rustix::process::geteuid().as_raw()
        && held.mode()&0o7777==0o600 && held.len()<=16384,"migration_selection_changed")?;
    let stamp=|m:&fs::Metadata|json!([migration_binding::identity(m),m.nlink(),m.len(),
        m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()]);
    let pinned=stamp(&held);let mut raw=Vec::new();
    std::io::Read::by_ref(&mut file).take(16385).read_to_end(&mut raw).map_err(err)?;
    need(raw==canonical(value)? && stamp(&fs::symlink_metadata(path).map_err(err)?)==pinned,"migration_selection_changed")?;
    #[cfg(test)] {
        let kind=if path.file_name().is_some_and(|n|n=="MIGRATION"){"marker"}else{"floor"};
        super::migration_io_fault::before(&format!("selection_{kind}_selected_file_sync"),path)?;
    }
    #[cfg(feature="migration-fault-observation")]
    let observation=super::migration_controller_observation::before(
        &format!("selection_{}_selected_file_sync",if path.file_name().is_some_and(|n|n=="MIGRATION"){"marker"}else{"floor"}),path,Some(&file))?;
    file.sync_all().map_err(err)?;
    #[cfg(feature="migration-fault-observation")] if let Some(observation)=observation {observation.after(path,Some(&file))?;}
    #[cfg(test)] {
        let kind=if path.file_name().is_some_and(|n|n=="MIGRATION"){"marker"}else{"floor"};
        super::migration_io_fault::before(&format!("selection_{kind}_selected_directory_sync"),path.parent().ok_or("migration_path")?)?;
    }
    #[cfg(feature="migration-fault-observation")] {
        let directory=File::open(path.parent().ok_or("migration_path")?).map_err(err)?;
        let observation=super::migration_controller_observation::before(
            &format!("selection_{}_selected_directory_sync",if path.file_name().is_some_and(|n|n=="MIGRATION"){"marker"}else{"floor"}),
            path.parent().ok_or("migration_path")?,Some(&directory))?;
        directory.sync_all().map_err(err)?;
        if let Some(observation)=observation {observation.after(path.parent().ok_or("migration_path")?,Some(&directory))?;}
    }
    #[cfg(not(feature="migration-fault-observation"))]
    File::open(path.parent().ok_or("migration_path")?).map_err(err)?.sync_all().map_err(err)?;
    need(stamp(&file.metadata().map_err(err)?)==pinned
        && stamp(&fs::symlink_metadata(path).map_err(err)?)==pinned,"migration_selection_changed")
}
fn publish(admission:&MigrationAdmission,path:&Path,value:&Value,old:Option<&Value>,kind:&str)->NativeResult<()> {
    admission.check()?;let pending=path.with_extension("pending");
    let current=if exists(path)?{Some(disk::load(path)?)}else{None};
    if current.as_ref()==Some(value) {
        need(!exists(&pending)?,"migration_selection_conflict")?;
        #[cfg(feature="migration-fault-observation")]
        return super::migration_controller_observation::selected_context("selected_recovered",||sync_selected(path,value));
        #[cfg(not(feature="migration-fault-observation"))]
        return sync_selected(path,value);
    }
    need(current.as_ref()==old,"migration_selection_conflict")?;
    if old.is_some() {admission.check_original_floor()?;}
    let raw=canonical(value)?;need(!raw.is_empty() && raw.len()<=16384,"migration_selection_bounds")?;
    // Exactly one inode was charged before this callback. A lost prefix write
    // resumes in that same inode; it cannot consume a second completion credit.
    #[cfg(feature="migration-fault-observation")] let observation=super::migration_controller_observation::before(&format!("selection_{kind}_pending_create"),&pending,None)?;
    let mut file=match OpenOptions::new().read(true).write(true).create_new(true).mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32|rustix::fs::OFlags::CLOEXEC.bits() as i32
            |rustix::fs::OFlags::NONBLOCK.bits() as i32).open(&pending) {
        Ok(file)=>{
            #[cfg(feature="migration-fault-observation")] if let Some(observation)=observation {observation.after(&pending,Some(&file))?;}
            file
        },
        Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>{
            #[cfg(feature="migration-fault-observation")] let observation=super::migration_controller_observation::before(&format!("selection_{kind}_pending_reopen"),&pending,None)?;
            let file=OpenOptions::new().read(true).write(true)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32|rustix::fs::OFlags::CLOEXEC.bits() as i32
                    |rustix::fs::OFlags::NONBLOCK.bits() as i32).open(&pending).map_err(err)?;
            #[cfg(feature="migration-fault-observation")] if let Some(observation)=observation {observation.after(&pending,Some(&file))?;}
            file
        },
        Err(e)=>return Err(err(e)),
    };
    let m=file.metadata().map_err(err)?;
    need(m.is_file() && m.nlink()==1 && m.uid()==rustix::process::geteuid().as_raw()
        && m.mode()&0o7777==0o600 && m.len()<=raw.len() as u64,"migration_selection_pending")?;
    let mut prefix=Vec::new();
    #[cfg(feature="migration-fault-observation")] let observation=super::migration_controller_observation::before(&format!("selection_{kind}_pending_read"),&pending,Some(&file))?;
    std::io::Read::by_ref(&mut file).take(raw.len() as u64+1).read_to_end(&mut prefix).map_err(err)?;
    #[cfg(feature="migration-fault-observation")] if let Some(observation)=observation {observation.after(&pending,Some(&file))?;}
    need(prefix.len() as u64==m.len() && raw.starts_with(&prefix),"migration_selection_pending")?;
    edge(kind,"opened")?;
    #[cfg(feature="migration-fault-observation")] let observation=super::migration_controller_observation::before(&format!("selection_{kind}_pending_seek"),&pending,Some(&file))?;
    file.seek(SeekFrom::Start(prefix.len() as u64)).map_err(err)?;
    #[cfg(feature="migration-fault-observation")] if let Some(observation)=observation {observation.after(&pending,Some(&file))?;}

    let middle=prefix.len()+(raw.len()-prefix.len())/2;
    #[cfg(test)] super::migration_io_fault::before(&format!("selection_{kind}_prefix_write"),&pending)?;
    #[cfg(feature="migration-fault-observation")] let observation=super::migration_controller_observation::before(&format!("selection_{kind}_prefix_write"),&pending,Some(&file))?;
    file.write_all(&raw[prefix.len()..middle]).map_err(err)?;
    #[cfg(feature="migration-fault-observation")] if let Some(observation)=observation {observation.after(&pending,Some(&file))?;}
    edge(kind,"prefix")?;
    #[cfg(test)] super::migration_io_fault::before(&format!("selection_{kind}_remainder_write"),&pending)?;
    #[cfg(feature="migration-fault-observation")] let observation=super::migration_controller_observation::before(&format!("selection_{kind}_remainder_write"),&pending,Some(&file))?;
    file.write_all(&raw[middle..]).map_err(err)?;
    #[cfg(feature="migration-fault-observation")] if let Some(observation)=observation {observation.after(&pending,Some(&file))?;}

    #[cfg(test)] super::migration_io_fault::before(&format!("selection_{kind}_file_sync"),&pending)?;
    #[cfg(feature="migration-fault-observation")] let observation=super::migration_controller_observation::before(&format!("selection_{kind}_file_sync"),&pending,Some(&file))?;
    file.sync_all().map_err(err)?;
    #[cfg(feature="migration-fault-observation")] if let Some(observation)=observation {observation.after(&pending,Some(&file))?;}
    edge(kind,"file_synced")?;
    admission.check()?;
    let named=fs::symlink_metadata(&pending).map_err(err)?;let held=file.metadata().map_err(err)?;
    need(held.nlink()==1 && named.nlink()==1 && named.len()==raw.len() as u64
        && migration_binding::identity(&held)==migration_binding::identity(&named),"migration_selection_changed")?;
    if let Some(old)=old {
        admission.check_original_floor()?;
        need(disk::load(path)?==*old,"migration_independent_floor_changed")?;
        #[cfg(test)] super::migration_io_fault::before(&format!("selection_{kind}_rename"),&pending)?;
        #[cfg(feature="migration-fault-observation")] let observation=super::migration_controller_observation::before(&format!("selection_{kind}_rename"),&pending,Some(&file))?;
        fs::rename(&pending,path).map_err(err)?;
        #[cfg(feature="migration-fault-observation")] if let Some(observation)=observation {observation.after(path,Some(&file))?;}
    } else {
        #[cfg(test)] super::migration_io_fault::before(&format!("selection_{kind}_rename"),&pending)?;
        #[cfg(feature="migration-fault-observation")] let observation=super::migration_controller_observation::before(&format!("selection_{kind}_rename"),&pending,Some(&file))?;
        rustix::fs::renameat_with(rustix::fs::CWD,&pending,rustix::fs::CWD,path,
            rustix::fs::RenameFlags::NOREPLACE).map_err(err)?;
        #[cfg(feature="migration-fault-observation")] if let Some(observation)=observation {observation.after(path,Some(&file))?;}
    }
    edge(kind,"renamed")?;
    #[cfg(test)] super::migration_io_fault::before(&format!("selection_{kind}_directory_sync"),path.parent().ok_or("migration_path")?)?;
    #[cfg(feature="migration-fault-observation")] {
        let directory=File::open(path.parent().ok_or("migration_path")?).map_err(err)?;
        let observation=super::migration_controller_observation::before(&format!("selection_{kind}_directory_sync"),
            path.parent().ok_or("migration_path")?,Some(&directory))?;
        directory.sync_all().map_err(err)?;
        if let Some(observation)=observation {observation.after(path.parent().ok_or("migration_path")?,Some(&directory))?;}
    }
    #[cfg(not(feature="migration-fault-observation"))]
    File::open(path.parent().ok_or("migration_path")?).map_err(err)?.sync_all().map_err(err)?;
    edge(kind,"directory_synced")?;
    #[cfg(feature="migration-fault-observation")]
    super::migration_controller_observation::selected_context("selected_fresh",||sync_selected(path,value))?;
    #[cfg(not(feature="migration-fault-observation"))]
    sync_selected(path,value)?;
    admission.check()
}
impl SqliteStore {
    /// The root bridge is already immutable and the two M4 renames are complete.
    /// Finish the same original selection after interruption. No workload can
    /// execute and the global/lifecycle guard remains in force throughout.
    pub fn select_migration_candidate(admission:&MigrationAdmission,bridge:ProtectedBridge)->NativeResult<Value> {
        #[cfg(feature="migration-fault-observation")] super::migration_controller_observation::authenticate(admission,"select")?;
        admission.check_for_write()?;bridge.check()?;
        need(admission.candidate_location()?==admission.source(),"migration_path_switch_required")?;
        let reference=bridge.reference();let marker_digest=write_digest(admission,&reference,"marker")?;
        let floor_digest=write_digest(admission,&reference,"floor")?;
        let manifest=&bridge.value()["archive_manifest"];
        let manifest=ProtectedArchiveManifest::open(Path::new(climax_ipc::text(&manifest["path"])?),climax_ipc::text(&manifest["sha256"])?)?;
        let report=Self::migration_candidate(admission,manifest,false,Some(&json!([marker_digest,floor_digest])))?;
        need(report==*bridge.value(),"migration_bridge_mapping")?;
        let broker=Record::from_value(admission.value()["owner"].clone(),"component")?;
        let marker=json!({"schema":migration_binding::SELECTION,"bridge":reference});
        let mut floor=report["target"]["floor"].clone();
        floor["schema"]=json!("climax.broker-floor/2");floor["format"]=json!("climax.broker-store/2");floor["migration"]=reference.clone();
        let floor_path=admission.state().join("broker-floor.json");
        let selected=disk::load(&floor_path)?;
        need(selected==floor || selected==admission.value()["source"]["floor"],"migration_independent_floor_changed")?;
        if selected!=floor {admission.check_original_floor()?;}
        let book=super::migration_capacity::MigrationBook::open(admission,false)?;let original=&admission.value()["capacity"]["original"];
        book.verify_native_store(original,"candidate",admission.source(),broker.value())?;
        let floor_domain=book.floor_domain(admission,original)?;
        for (kind,domain,path,value,old,digest) in [
            ("marker","candidate",admission.source().join(migration_binding::MARKER),&marker,None,&marker_digest),
            ("floor",floor_domain,floor_path.clone(),&floor,Some(&admission.value()["source"]["floor"]),&floor_digest)] {
            let record=book.lookup(original)?;
            let moving=record["state"]=="consuming" || record["state"]=="recovery_held";
            let already=exists(&path)? && disk::load(&path)?==*value && !exists(&path.with_extension("pending"))?;
            let finish=||publish(admission,&path,value,old,kind);
            if moving && record["transfer"]["store"]==domain {
                book.recover_storage_write_bound(original,domain,Some(digest),|_|{
                    finish()?;
                    Ok(((),json!({"original":original,"floor_sha256":hash(&canonical(&floor)?),
                        "receipt_sha256":hash(&canonical(&json!({"kind":kind,"value":value}))?),"outcome":"pending"})))
                })?;
            } else if already {
                // A later floor transfer may be pending. Repeating the marker
                // durability barrier consumes no second extent or inode.
                #[cfg(feature="migration-fault-observation")]
                super::migration_controller_observation::selected_context("selected_recovered",||sync_selected(&path,value))?;
                #[cfg(not(feature="migration-fault-observation"))]
                sync_selected(&path,value)?;
            } else {
                need(!moving && record["state"]=="admitted","migration_selection_recovery_required")?;
                let part=record["parts"].as_array().ok_or("capacity_parts")?.iter().find(|p|p["store"]==domain).ok_or("capacity_part")?;
                need(uint(&part["remaining"] )?>=65536,"migration_selection_reserve_insufficient")?;
                book.write_bound(original,domain,uint(&part["remaining"] )?,1,Some(digest),finish)?;
            }
        }
        need(book.lookup(original)?["state"]=="admitted","migration_selection_recovery_required")?;
        let selected=migration_binding::Selection::open(admission.state(),&broker,&floor)?.ok_or("migration_selection_incomplete")?;
        selected.check()?;bridge.check()?;admission.check()?;
        Ok(json!({"schema":"climax.broker-migration-selected/1","transaction_id":admission.value()["transaction_id"],
            "bridge":reference,"floor":floor,"phase":"M5","activation_complete":false}))
    }
}
