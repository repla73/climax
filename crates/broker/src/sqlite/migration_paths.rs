//! M4 path publication under the original stopped-cohort leases and credit.
//! No selected floor, service activation, guard removal or effect replay.
use super::*;
use climax_ipc::{Result as NativeResult,need,err,uint};
use climax_ipc::migration::{MigrationAdmission,ProtectedBridge,ProtectedArchiveManifest};
use climax_contracts::canonical::canonical;
use serde_json::{Value,json};

fn edge(point:&str)->NativeResult<()> {
    #[cfg(test)]
    if std::env::var_os("CLIMAX_CHECKPOINT_ARM").is_some_and(|p|Path::new(&p).is_file()) {
        let stage=format!("paths_{point}");
        if std::env::var("CLIMAX_SQLITE_CRASH").as_deref()==Ok(&stage) {
            let code=match std::env::var("CLIMAX_SQLITE_FAILURE").as_deref() {
                Ok("EIO")=>Some(rustix::io::Errno::IO),Ok("ENOSPC")=>Some(rustix::io::Errno::NOSPC),
                Ok("EDQUOT")=>Some(rustix::io::Errno::DQUOT),_=>None,
            };
            if let Some(code)=code {return Err(err(std::io::Error::from_raw_os_error(code.raw_os_error())));}
        }
        super::fault(&stage);
    }
    #[cfg(not(test))] let _=point;
    Ok(())
}
fn absent(path:&Path)->NativeResult<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),
        Err(e)=>Err(err(e)),Ok(_)=>Err("migration_path_publication_conflict".into()),
    }
}
fn selected(admission:&MigrationAdmission)->NativeResult<bool> {
    admission.check()?;
    Ok(admission.source_location()?==admission.retained_source()
        && admission.candidate_location()?==admission.source())
}
fn publish(admission:&MigrationAdmission,bridge:&ProtectedBridge)->NativeResult<()> {
    admission.check_original_floor()?;bridge.check()?;
    need(admission.retained_source().parent()==Some(admission.state())
        && admission.candidate().parent()==Some(admission.state()),"migration_path_publication_parent")?;
    let parent=File::open(admission.state()).map_err(err)?;
    let before=parent.metadata().map_err(err)?;
    let check=||->NativeResult<()> {
        admission.check_original_floor()?;bridge.check()?;
        need(migration_binding::identity(&fs::symlink_metadata(admission.state()).map_err(err)?)
            ==migration_binding::identity(&before),"migration_path_publication_parent")?;
        Ok(())
    };
    check()?;
    if admission.source_location()?==admission.source() {
        need(admission.candidate_location()?==admission.candidate(),"migration_path_publication_conflict")?;
        absent(admission.retained_source())?;
        edge("before_retention")?;check()?;
        #[cfg(test)] super::migration_io_fault::before("paths_retention_rename",admission.source())?;
        #[cfg(feature="migration-fault-observation")] let observation=super::migration_controller_observation::before("paths_retention_rename",admission.source(),None)?;
        rustix::fs::renameat_with(rustix::fs::CWD,admission.source(),rustix::fs::CWD,admission.retained_source(),
            rustix::fs::RenameFlags::NOREPLACE).map_err(err)?;
        #[cfg(feature="migration-fault-observation")] if let Some(observation)=observation {observation.after(admission.retained_source(),None)?;}

        edge("retained")?;check()?;
        #[cfg(test)] super::migration_io_fault::before("paths_retention_sync",admission.state())?;
        #[cfg(feature="migration-fault-observation")] let observation=super::migration_controller_observation::before("paths_retention_sync",admission.state(),Some(&parent))?;
        parent.sync_all().map_err(err)?;
        #[cfg(feature="migration-fault-observation")] if let Some(observation)=observation {observation.after(admission.state(),Some(&parent))?;}
        edge("retention_synced")?;check()?;
    }
    need(admission.source_location()?==admission.retained_source(),"migration_path_publication_conflict")?;
    // Repeat the first directory barrier after a lost rename/fsync reply.
    #[cfg(test)] super::migration_io_fault::before("paths_retention_resync",admission.state())?;
    #[cfg(feature="migration-fault-observation")] let observation=super::migration_controller_observation::before("paths_retention_resync",admission.state(),Some(&parent))?;
    parent.sync_all().map_err(err)?;
    #[cfg(feature="migration-fault-observation")] if let Some(observation)=observation {observation.after(admission.state(),Some(&parent))?;}
    check()?;
    if admission.candidate_location()?==admission.candidate() {
        absent(admission.source())?;
        edge("before_candidate")?;check()?;
        #[cfg(test)] super::migration_io_fault::before("paths_candidate_rename",admission.candidate())?;
        #[cfg(feature="migration-fault-observation")] let observation=super::migration_controller_observation::before("paths_candidate_rename",admission.candidate(),None)?;
        rustix::fs::renameat_with(rustix::fs::CWD,admission.candidate(),rustix::fs::CWD,admission.source(),
            rustix::fs::RenameFlags::NOREPLACE).map_err(err)?;
        #[cfg(feature="migration-fault-observation")] if let Some(observation)=observation {observation.after(admission.source(),None)?;}

        edge("candidate")?;check()?;
    }
    need(selected(admission)?,"migration_path_publication_conflict")?;
    #[cfg(test)] super::migration_io_fault::before("paths_candidate_sync",admission.state())?;
    #[cfg(feature="migration-fault-observation")] let observation=super::migration_controller_observation::before("paths_candidate_sync",admission.state(),Some(&parent))?;
    parent.sync_all().map_err(err)?;
    #[cfg(feature="migration-fault-observation")] if let Some(observation)=observation {observation.after(admission.state(),Some(&parent))?;}
    edge("candidate_synced")?;check()
}
impl SqliteStore {
    /// Publish/recover only this independently sealed M3 bridge's exact roots.
    /// The shared book stays locked across both renames and their directory
    /// barriers. Only its original M4 transfer can reconcile the middle gap.
    pub fn publish_migration_paths(admission:&MigrationAdmission,bridge:ProtectedBridge)->NativeResult<Value> {
        #[cfg(feature="migration-fault-observation")] super::migration_controller_observation::authenticate(admission,"paths")?;
        admission.check_original_floor()?;bridge.check()?;
        if admission.source_location()?==admission.source() {
            absent(admission.retained_source())?;
        }
        let reference=bridge.reference();
        let digest=hash(&canonical(&json!({"stage":"M4","intent":admission.value(),"bridge":reference}))?);
        let manifest=&bridge.value()["archive_manifest"];
        let manifest=ProtectedArchiveManifest::open(Path::new(climax_ipc::text(&manifest["path"])?),
            climax_ipc::text(&manifest["sha256"])?)?;
        let report=Self::migration_candidate(admission,manifest,false,Some(&json!([digest])))?;
        need(report==*bridge.value(),"migration_bridge_mapping")?;
        let book=super::migration_capacity::MigrationBook::open(admission,false)?;let original=&admission.value()["capacity"]["original"];
        book.verify_native_store(original,"inspection",admission.state(),&admission.value()["owner"])?;
        let record=book.lookup(original)?;
        let moving=record["state"]=="consuming" || record["state"]=="recovery_held";
        if moving {
            book.recover_storage_write_bound(original,"inspection",Some(&digest),|_|{
                publish(admission,&bridge)?;
                Ok(((),json!({"original":original,"floor_sha256":hash(&canonical(&admission.value()["source"]["floor"])?),
                    "receipt_sha256":hash(&canonical(&json!({"stage":"M4","bridge":reference,
                        "retained":admission.retained_source(),"selected":admission.source()}))?),"outcome":"pending"})))
            })?;
        } else if selected(admission)? {
            need(record["state"]=="admitted","migration_paths_recovery_required")?;
            // Existing exact publication: durability barriers only, no fresh
            // reservation, pathname change, native revision or floor.
            publish(admission,&bridge)?;
        } else {
            need(record["state"]=="admitted" && admission.source_location()?==admission.source()
                && admission.candidate_location()?==admission.candidate(),"migration_paths_recovery_required")?;
            let part=record["parts"].as_array().ok_or("capacity_parts")?.iter()
                .find(|p|p["store"]=="inspection").ok_or("capacity_part")?;
            need(uint(&part["remaining"])?>=65536,"migration_paths_reserve_insufficient")?;
            book.write_bound(original,"inspection",uint(&part["remaining"])?,0,Some(&digest),
                ||publish(admission,&bridge))?;
        }
        need(book.lookup(original)?["state"]=="admitted" && selected(admission)?,"migration_paths_recovery_required")?;
        admission.check_original_floor()?;bridge.check()?;
        Ok(json!({"schema":"climax.broker-migration-paths/1","transaction_id":admission.value()["transaction_id"],
            "bridge":reference,"retained":admission.retained_source(),"selected":admission.source(),
            "phase":"M4","floor_selected":false,"activation_complete":false}))
    }
}
