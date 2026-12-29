//! Candidate materialization only. Root installer publication M4–M6 is separate.
//! No source SQLite connection, selected-path rename, floor update or operation
//! execution occurs here. The complete immutable /1 archive remains mandatory.
use super::*;
use serde_json::{Value,json};
use climax_ipc::{Result as NativeResult,need,keys,uint};
use climax_ipc::migration::{MigrationAdmission,ProtectedArchiveManifest,BRIDGE};

fn floor_value(f:&RecoveryFloor)->Value {
    json!({"revision":f.revision,"sequence":f.sequence,"claims":f.claims,"attempts":f.attempts,"digest":f.digest})
}
fn original(op:&crate::store::Operation,generation:&Value)->Value {
    let p=op.plan().value();let admin=!p["components"]["helper"].is_null();
    json!({"host":{"host_ref":p["identity"]["host_ref"],"host_generation":p["identity"]["host_generation"]},
        "broker":p["components"]["broker"],"operation_id":p["owner"]["operation_id"],
        "request_digest":p["request_fingerprint"],"retry_digest":op.t0().value()["retry_slot"],
        "route":if admin {"admin"} else {"ordinary"},"generation":generation,
        "native_owner":p["components"][if admin {"helper"} else {"supervisor"}]})
}
// Physical activation quiescence is independent of the durable output cursor:
// a settled original can be quiescent while it still owns completion capacity.
fn activation_obligation(op:&crate::store::Operation)->bool {
    !op.terminal() || op.settlement().is_none_or(|s|s.value()["outcome"]=="outcome_unknown"
        || s.value()["facts"]["cleanup"]!="proven" || s.value()["facts"]["residue"]!="none"
        || s.value()["facts"]["output"]!="proven")
}
pub(super) fn activation_quiescent(state:&DomainState)->bool {
    state.update_quiescent() && crate::physical_client::administrative_operations_settled(state)
        && state.operations().values().all(|op|!activation_obligation(op))
}
// The original Book authenticates its paired floors at retirement. A later
// stopped floor can advance. Comparing it to the old floor would lose valid history.
fn retired_credit(op: &crate::store::Operation, binding: &Value, retained: &Value) -> NativeResult<bool> {
    if retained["state"] == "admitted" {
        need(retained["retirement"].is_null(), "migration_original_recovery_required")?;
        return Ok(false);
    }
    let proof = &retained["retirement"];
    need(retained["state"] == "retired" && retained["original"] == *binding
        && proof["schema"] == "climax.execution-retention/1" && op.result_disposable()
        && retained["transfer"].is_null() && retained["rearm"].is_null(), "migration_original_recovery_required")?;
    climax_ipc::completion_capacity::Book::check_settlement_proof(binding, proof)?;
    Ok(true)
}
fn completed_image_with_remaining(current:u64,profile:&Value,retained:&Value)->NativeResult<u64> {
    let remaining=uint(&profile["image_growth_bytes"])?
        .checked_sub(uint(&retained["image_consumed"])?).ok_or("migration_image_credit_changed")?;
    current.checked_add(remaining).ok_or("migration_image_headroom".into())
}
pub(super) fn eligibility(admission:&MigrationAdmission,book:&super::migration_capacity::MigrationBook<'_>,state:&DomainState)->NativeResult<()> {
    let v=admission.value();let e=&v["eligibility"];
    keys(e,&["schema","measurement_sha256","max_source_bytes","max_history_rows","max_history_payload_bytes",
        "max_current_image_bytes","max_completed_image_bytes","owners"])?;
    need(e["schema"]=="climax.broker-migration-qualification/1"
        && e["measurement_sha256"]==book.qualification()?["measurement_sha256"],"migration_qualification_required")?;
    let current=codec::encode(state)?.len() as u64;
    need(current<=uint(&e["max_current_image_bytes"])? && uint(&e["max_current_image_bytes"])?<=codec::MAX_IMAGE as u64
        && uint(&e["max_completed_image_bytes"])?<=codec::MAX_IMAGE as u64,"migration_image_headroom")?;
    let owners=e["owners"].as_object().ok_or("migration_completion_obligations")?;
    let pending=crate::output_collection::completion_obligations(state)?;
    need(owners.len()==pending.len(),"migration_completion_obligations")?;
    let mut completed=current;
    for id in pending {
        let op=state.operations().get(&id).ok_or("migration_completion_obligations")?;
        let record=owners.get(&id).ok_or("migration_completion_obligations")?;
        keys(record,&["original","admission_sha256"])?;
        let binding=original(op,&record["original"]["generation"]);
        need(binding==record["original"],"migration_original_owner_changed")?;
        let retained=book.lookup(&binding)?;
        let receipt=book.admission_receipt(&binding)?;
        need(hash(&climax_contracts::canonical::canonical(&receipt)?)==record["admission_sha256"],"migration_original_reservation_changed")?;
        if retired_credit(op, &binding, &retained)? { continue; }
        // Consumed image credit is already represented by the current image.
        // Preserve all remaining original credit without counting it twice.
        completed=completed_image_with_remaining(completed,&book.profile(&binding)?,&retained)?;
    }
    need(completed<=uint(&e["max_completed_image_bytes"] )?,"migration_image_headroom")
}
impl SqliteStore {
    /// Materialize/resume the exact original M3 candidate. Success returns an
    /// unsealed native report; it is not a migration bridge, selected floor or
    /// installation completion. Only the existing root transaction may seal and
    /// publish it after independently rechecking M0–M3 custody and reservations.
    pub fn import_migration_candidate(admission:&MigrationAdmission,manifest:ProtectedArchiveManifest)->NativeResult<Value> {
        Self::migration_candidate(admission,manifest,true,None)
    }
    /// Verify the exact prepared import after either authorized M4 rename.
    /// This never initializes, checkpoints, selects a floor or repairs bytes.
    pub fn verify_migration_candidate(admission:&MigrationAdmission,manifest:ProtectedArchiveManifest)->NativeResult<Value> {
        Self::migration_candidate(admission,manifest,false,None)
    }
    pub(super) fn migration_candidate(admission:&MigrationAdmission,manifest:ProtectedArchiveManifest,materialize:bool,pending_selection:Option<&Value>)->NativeResult<Value> {
        if materialize {admission.check_materialization()?;} else {admission.check()?;}
        let candidate=admission.candidate_location()?;
        let v=admission.value();let broker=Record::from_value(v["owner"].clone(),"component")?;
        // A valid archive from another root-controlled locator is not the
        // candidate reserved by this exact stopped-cohort intent.
        let m=manifest.value();let root=fs::symlink_metadata(admission.archive()).map_err(climax_ipc::err)?;
        let archive_pin=json!({"dev":root.dev(),"ino":root.ino(),"uid":root.uid(),"gid":root.gid(),"mode":root.mode()});
        need(m["root"]["path"]==v["archive"]["path"] && archive_pin==v["archive"]["root"]
            && manifest.reference()["path"]==v["archive"]["manifest_path"],
            "migration_archive_intent_changed")?;
        let prepared=v["archive"]["prepared_files"].as_object().ok_or("migration_archive_preparation")?;
        let sealed=m["files"].as_object().ok_or("migration_archive_files")?;
        need(prepared.len()==sealed.len() && prepared.iter().all(|(name,pin)|sealed.get(name).is_some_and(|f|
            f["identity"]["dev"]==pin["dev"] && f["identity"]["ino"]==pin["ino"])),"migration_archive_preparation_changed")?;
        need(migration_binding::identity(&fs::symlink_metadata(admission.archive().join("original")).map_err(climax_ipc::err)?)==v["archive"]["original_root"],
            "migration_archive_intent_changed")?;
        let mut archive=archive_access::VerifiedArchive::open(manifest,&broker,&v["transaction_id"],&v["source"],&v["source"]["floor"])?;
        let state=archive.revision(archive.floor().revision)?;
        let book=super::migration_capacity::MigrationBook::open(admission,false)?;eligibility(admission,&book,&state)?;
        let original=&v["capacity"]["original"];
        let write_digest=hash(&climax_contracts::canonical::canonical(&json!({"stage":"M3","intent":v}))?);
        book.verify_native_store(original,"candidate",&candidate,broker.value())?;
        let expected=checkpoint::import_floor(&state)?;
        need(expected.revision==archive.floor().revision && expected.sequence==archive.floor().sequence
            && expected.claims==archive.floor().claims && expected.attempts==archive.floor().attempts
            && expected.digest!=archive.floor().digest,"migration_floor_mapping")?;
        let held=admission.candidate_lease()?;
        let mut check=||->NativeResult<()> {if materialize {admission.check_materialization()?;} else {admission.check()?;}archive.check()?;Ok(())};
        let record=book.lookup(original)?;
        if materialize {
        if record["state"]=="consuming" || record["state"]=="recovery_held" {
            // Recovery is confined to this exact candidate, source proof and
            // original capacity transfer. It does not publish a selected floor,
            // grant dispatch or execute any retained operation.
            book.recover_storage_write_bound(original,"candidate",Some(&write_digest),|_|{
                checkpoint::import_reserved(admission.candidate(),admission.source(),&state,&expected,&held,&mut check)?;
                need(checkpoint::verify_import_readonly(admission.candidate(),admission.source(),&state,&expected,&mut check)?,"migration_candidate_incomplete")?;
                check()?;
                let proof=json!({"original":original,"floor_sha256":hash(&climax_contracts::canonical::canonical(&floor_value(&expected))?),
                    "receipt_sha256":hash(&climax_contracts::canonical::canonical(&json!({"transaction_id":v["transaction_id"],"candidate":v["candidate"],
                        "floor":floor_value(&expected),"logical_head":archive.proof()["logical_head"]}))?),"outcome":"pending"});
                Ok(((),proof))
            })?;
        } else {
            need(record["state"]=="admitted","migration_candidate_reconciliation_required")?;
        }
        // A completed but unacknowledged import is verified read-only. Never
        // recreate an existing schema or advance its revision to manufacture M3.
        if !checkpoint::verify_import_readonly(admission.candidate(),admission.source(),&state,&expected,&mut check)? {
            let part=record["parts"].as_array().ok_or("capacity_parts")?.iter().find(|p|p["store"]=="candidate").ok_or("capacity_part")?;
            let inodes=uint(&part["inodes"] )?.checked_sub(uint(&part["inode_consumed"])?).ok_or("capacity_credit_changed")?;
            need(inodes>=3,"migration_candidate_inodes_required")?;
            book.write_bound(original,"candidate",uint(&part["remaining"] )?,3,Some(&write_digest),||{
                checkpoint::import_reserved(admission.candidate(),admission.source(),&state,&expected,&held,&mut check)
            })?;
        }
        }
        let current=book.lookup(original)?;
        // M4 can be between either path rename; M5 requires the selected root.
        // Only the caller's exact phase/bridge/intent digest admits the original
        // storage transfer. Ordinary materialization never enters this branch.
        let selection_recovery=pending_selection.is_some_and(|digests|!materialize
            && (current["state"]=="consuming" || current["state"]=="recovery_held")
            && digests.as_array().is_some_and(|values|values.contains(&current["transfer"]["write_digest"]))
            && (current["transfer"]["store"]=="inspection"
                || candidate==admission.source() && ["candidate","broker"].iter()
                    .any(|domain|current["transfer"]["store"]==*domain)));
        need(current["state"]=="admitted" || selection_recovery,"migration_candidate_reconciliation_required")?;
        need(checkpoint::verify_import_readonly(&candidate,admission.source(),&state,&expected,&mut check)?,"migration_candidate_incomplete")?;
        check()?;
        let manifest=archive.manifest_reference();
        // The permanent bridge uses exact identity tuples; inventory lengths
        // are intentionally excluded because the selected DB will grow.
        let target_root=migration_binding::identity(&fs::symlink_metadata(&candidate).map_err(climax_ipc::err)?);
        let mut target_files=serde_json::Map::new();
        for name in ["FORMAT","writer.lock","broker.sqlite3"] {
            target_files.insert(name.into(),migration_binding::identity(&fs::symlink_metadata(candidate.join(name)).map_err(climax_ipc::err)?));
        }
        check()?;
        Ok(json!({"schema":BRIDGE,"transaction_id":v["transaction_id"],"owner":v["owner"],"source":v["source"],
            "archive_manifest":{"path":manifest["path"],"sha256":manifest["sha256"]},"old_floor":v["source"]["floor"],
            "target":{"path":admission.source(),"root":target_root,"files":target_files,
                "format":"climax.broker-store/2","sqlite":{"application_id":1129073972,"user_version":3,
                    "source_id":SOURCE_ID,"schema_sha256":hash(checkpoint::SQL.as_bytes())},"floor":floor_value(&expected),"logical_head":archive.proof()["logical_head"]},
            "reader":v["reader"],"conversion":1,"phase":"M3"}))
    }
}

#[cfg(test)]
#[path="migration_import_tests.rs"]
mod tests;

#[cfg(test)]
#[path="migration_completion_tests.rs"]
mod completion_tests;
