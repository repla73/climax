//! Read-only selected /2 proof under the original stopped-cohort descriptions.
//! No floor repair, SQLite writer, reservation transfer, release or activation.
use super::*;
use climax_ipc::{Result as NativeResult,need,err,production as disk};
use climax_ipc::migration::{MigrationAdmission,ProtectedBridge,ProtectedMigrationIntent,ProtectedMigrationCompletion};
use serde_json::{Value,json};
use std::os::unix::ffi::OsStrExt;

fn stamp(m:&fs::Metadata)->Value {
    json!([migration_binding::identity(m),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()])
}
struct Pin {path:PathBuf,file:File,stamp:Value}
impl Pin {
    fn open(path:PathBuf)->NativeResult<Self> {
        let file=File::from(rustix::fs::open(&path,rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::NOFOLLOW
            |rustix::fs::OFlags::CLOEXEC|rustix::fs::OFlags::NONBLOCK,rustix::fs::Mode::empty()).map_err(err)?);
        let m=file.metadata().map_err(err)?;
        need(m.is_file() && m.nlink()==1 && m.uid()==rustix::process::geteuid().as_raw()
            && m.mode()&0o022==0,"migration_inspection_custody")?;
        let pin=Self{path,file,stamp:stamp(&m)};pin.check()?;Ok(pin)
    }
    fn check(&self)->NativeResult<()> {
        need(stamp(&self.file.metadata().map_err(err)?)==self.stamp
            && stamp(&fs::symlink_metadata(&self.path).map_err(err)?)==self.stamp,"migration_inspection_changed")
    }
}
pub(crate) struct MigrationInspection<'a> {
    admission:&'a MigrationAdmission,selection:migration_binding::Selection,pins:Vec<Pin>,root_stamp:Value,report:Value,
    completion:Option<CompletedCapacity>,
}
impl MigrationInspection<'_> {
    pub(crate) fn check(&self)->NativeResult<()> {
        self.admission.check()?;self.selection.check()?;
        need(stamp(&fs::symlink_metadata(self.admission.source()).map_err(err)?)==self.root_stamp,
            "migration_inspection_changed")?;
        for pin in &self.pins {pin.check()?;}
        if let Some(completion)=&self.completion {completion.check()?;}
        need(disk::load(&self.admission.state().join("broker-floor.json"))?==self.report["floor"],
            "migration_independent_floor_changed")
    }
    pub(crate) fn report(&self)->&Value {&self.report}
}

// M6 retires only unused migration capacity before removing the root guard.
// A crash between those steps must remain inspectable, without re-admitting
// the migration or accepting an ordinary operation's terminal claim.
fn completed_binding(intent:&Value,intent_ref:&Value,bridge:&Value,reservation:&Value,
    completion:&Value,completion_ref:&Value,receipt:&Value)->NativeResult<()> {
    let original=&intent["capacity"]["original"];
    need(original["route"]=="migration" && original["operation_id"]==intent["transaction_id"]
        && reservation["state"]=="retired" && reservation["original"]==*original
        && completion["schema"]=="climax.broker-storage-migration-result/1"
        && completion["phase"]=="M6" && completion["old_history_retained"]==true
        && completion["intent"]==*intent_ref && completion["bridge"]==*bridge
        && completion["transaction_id"]==intent["transaction_id"]
        && receipt["request"]["transaction_id"]==intent["transaction_id"]
        && receipt["request"]["current"]==intent["reader"]["release_sha256"]
        && receipt["result"]==completion["result"]
        && receipt["result"]["transaction_id"]==intent["transaction_id"]
        && receipt["result"]["release"]==intent["reader"]["release_sha256"]
        && receipt["result"]["activation_digest"]==completion["activation_sha256"]
        && completion["native_receipt_sha256"]==hash(&climax_contracts::canonical::canonical(receipt)?),
        "migration_original_completion_required")?;
    need(reservation["retirement"]==json!({"schema":"climax.migration-capacity-retirement/1",
        "original":original,"completion":completion_ref,
        "native_receipt_sha256":completion["native_receipt_sha256"]}),
        "migration_original_completion_required")
}
struct CompletedCapacity {record:ProtectedMigrationCompletion,intent:ProtectedMigrationIntent,receipt_path:PathBuf,receipt:Value}
impl CompletedCapacity {
    fn open(admission:&MigrationAdmission,bridge:&ProtectedBridge,reservation:&Value)->NativeResult<Option<Self>> {
        if reservation["state"]=="admitted" {return Ok(None);}
        need(admission.stage()=="inspection" && reservation["state"]=="retired",
            "migration_selection_recovery_required")?;
        let path=admission.intent_path().with_extension("completion.json");
        let raw=climax_ipc::read_regular(&path,1_048_576)?;
        let record=ProtectedMigrationCompletion::open(&path,&hash(&raw))?;
        let raw=climax_ipc::read_regular(&admission.intent_path(),1_048_576)?;
        let intent=ProtectedMigrationIntent::open(&admission.intent_path(),&hash(&raw))?;
        need(intent.value()==admission.value(),"migration_original_completion_required")?;
        let receipt_path=admission.state().parent().ok_or("migration_path")?.join("lifecycle/transactions")
            .join(format!("{}.json",climax_ipc::text(&admission.value()["transaction_id"])?));
        let receipt=disk::load(&receipt_path)?;
        completed_binding(admission.value(),&intent.reference(),&bridge.reference(),reservation,
            record.value(),&record.reference(),&receipt)?;
        let out=Self{record,intent,receipt_path,receipt};out.check()?;Ok(Some(out))
    }
    fn check(&self)->NativeResult<()> {
        self.record.check()?;self.intent.check()?;
        need(disk::load(&self.receipt_path)?==self.receipt,"migration_original_receipt_changed")
    }
}
impl SqliteStore {
    /// The actual selected SQL image supplies the native inspection proof. The
    /// immutable archive/bridge independently verifies continuity, but never
    /// substitutes an old image or claimed quiescence for this current replay.
    pub(crate) fn inspect_migration_selected<'a>(admission:&'a MigrationAdmission,
        bridge:ProtectedBridge)->NativeResult<MigrationInspection<'a>> {
        admission.check_inspection_bridge(&bridge.reference())?;bridge.check()?;
        need(admission.candidate_location()?==admission.source(),"migration_path_switch_required")?;
        let root=admission.source();let broker=Record::from_value(admission.value()["owner"].clone(),"component")?;
        let selected=disk::load(&admission.state().join("broker-floor.json"))?;
        let mut expected=bridge.value()["target"]["floor"].clone();
        expected["schema"]=json!("climax.broker-floor/2");expected["format"]=json!("climax.broker-store/2");
        expected["migration"]=bridge.reference();
        need(selected==expected,"migration_selection_incomplete")?;
        let selection=migration_binding::Selection::open(admission.state(),&broker,&selected)?.ok_or("migration_selection_incomplete")?;
        need(selection.reference()==bridge.reference(),"migration_bridge_mapping")?;
        let root_stamp=stamp(&fs::symlink_metadata(root).map_err(err)?);
        let mut pins=vec![Pin::open(admission.state().join("broker-floor.json"))?];
        for entry in fs::read_dir(root).map_err(err)? {
            let entry=entry.map_err(err)?;let name=entry.file_name();let name=name.to_str().ok_or("migration_candidate_files")?;
            need(name!="MIGRATION.pending","migration_selection_incomplete")?;
            let pin=Pin::open(entry.path())?;
            if ["broker.sqlite3-wal","broker.sqlite3-journal"].contains(&name) {
                need(pin.file.metadata().map_err(err)?.len()==0,"migration_candidate_reconciliation_required")?;
            }
            pins.push(pin);
        }
        let floor=crate::production::minimum(&selected)?;
        let quoted=root.join("broker.sqlite3").as_os_str().as_bytes().iter().map(|b|format!("%{b:02X}")).collect::<String>();
        let mut conn=Connection::open_with_flags(format!("file:{quoted}?immutable=1"),OpenFlags::SQLITE_OPEN_READ_ONLY
            |OpenFlags::SQLITE_OPEN_URI|OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(err)?;
        conn.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;").map_err(err)?;
        need(conn.query_row("SELECT sqlite_source_id()",[],|r|r.get::<_,String>(0)).map_err(err)?==SOURCE_ID,"migration_sqlite_source")?;
        check_schema_for_format(&conn,Some(true))?;check_identity(&conn,root,"active")?;
        let actual=recover_replay(&mut conn,Some((&broker,&floor)),true)?;
        need(RecoveryFloor::of(&actual.state,actual.digest)==floor,"migration_candidate_unexpected_write")?;
        selection.verify_head(&actual.state,&floor)?;
        let book=super::migration_capacity::MigrationBook::open(admission,false)?;
        let reservation=book.lookup(&admission.value()["capacity"]["original"])?;
        let completion=CompletedCapacity::open(admission,&bridge,&reservation)?;
        migration_import::eligibility(admission,&book,&actual.state)?;
        let quiescent=migration_import::activation_quiescent(&actual.state);
        let report=json!({"schema":"climax.store-inspection/1","domain":"broker","owner":broker.value(),"outcome":"compatible",
            "floor":selected,"source":{"root":bridge.value()["target"]["root"],"files":bridge.value()["target"]["files"],
                "inspection":"original migration leases; immutable selected SQL replay"},
            "readable_capabilities":checkpoint::CAPABILITIES,"required_capabilities":actual.required,
            "migration_required":false,"native_policy_selection":inspected_native_selection(actual.state.native_policy()),
            "proof":{"floor":selected,"quiescent":quiescent,"operations":actual.state.operations().len(),
                "claims":actual.state.claims().len(),"pi_floor":Value::Null},
            "migration":{"transaction_id":admission.value()["transaction_id"],"bridge":bridge.reference(),
                "activation_complete":completion.is_some()}});
        drop(book);drop(conn);
        let result=MigrationInspection{admission,selection,pins,root_stamp,report,completion};result.check()?;Ok(result)
    }
}

#[cfg(test)]
mod completion_tests {
    use super::*;
    #[test]
    fn retired_migration_inspection_requires_the_exact_original_m6_and_native_receipt() {
        let original=json!({"route":"migration","operation_id":"original"});
        let intent=json!({"transaction_id":"original","capacity":{"original":original},
            "reader":{"release_sha256":"a".repeat(64)}});
        let intent_ref=json!({"path":"/fixture/intent.json","sha256":"b".repeat(64)});
        let bridge=json!({"path":"/fixture/bridge.json","sha256":"c".repeat(64)});
        let reference=json!({"path":"/fixture/intent.completion.json","sha256":"d".repeat(64)});
        let result=json!({"transaction_id":"original","release":"a".repeat(64),"activation_digest":"e".repeat(64)});
        let receipt=json!({"request":{"transaction_id":"original","current":"a".repeat(64)},"result":result});
        let completion=json!({"schema":"climax.broker-storage-migration-result/1","phase":"M6",
            "old_history_retained":true,"transaction_id":"original","intent":intent_ref,"bridge":bridge,
            "result":result,"activation_sha256":"e".repeat(64),
            "native_receipt_sha256":hash(&climax_contracts::canonical::canonical(&receipt).unwrap())});
        let reservation=json!({"original":original,"state":"retired","retirement":{
            "schema":"climax.migration-capacity-retirement/1","original":original,"completion":reference,
            "native_receipt_sha256":completion["native_receipt_sha256"]}});
        completed_binding(&intent,&intent_ref,&bridge,&reservation,&completion,&reference,&receipt).unwrap();
        for pointer in ["/phase","/transaction_id","/intent/sha256","/bridge/sha256","/native_receipt_sha256"] {
            let mut changed=completion.clone();*changed.pointer_mut(pointer).unwrap()=json!("foreign");
            assert!(completed_binding(&intent,&intent_ref,&bridge,&reservation,&changed,&reference,&receipt).is_err());
        }
        let mut ordinary=reservation.clone();ordinary["original"]["route"]=json!("ordinary");
        assert!(completed_binding(&intent,&intent_ref,&bridge,&ordinary,&completion,&reference,&receipt).is_err());
        let mut wrong=receipt.clone();wrong["request"]["transaction_id"]=json!("foreign");
        assert!(completed_binding(&intent,&intent_ref,&bridge,&reservation,&completion,&reference,&wrong).is_err());
    }
}
