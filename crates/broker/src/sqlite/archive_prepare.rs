//! M2 preparation in a root-precreated, unselected native-owned archive. Source is never
//! opened writable. Root seals the verified result before M3 can consume it.
use super::*;
use climax_ipc::{Result as NativeResult,need,err,text,uint};
use climax_ipc::migration::{MigrationAdmission,ARCHIVE_MANIFEST};
use serde_json::{Value,json};
use std::{collections::{BTreeMap,BTreeSet},io::{Read,Seek,SeekFrom},os::unix::ffi::OsStrExt};

fn pin(m:&fs::Metadata)->Value {json!({"dev":m.dev(),"ino":m.ino(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode()})}
fn immutable(path:&Path)->NativeResult<Connection> {
    let name=path.as_os_str().as_bytes().iter().map(|b|format!("%{b:02X}")).collect::<String>();
    let c=Connection::open_with_flags(format!("file:{name}?immutable=1"),OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_URI|OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(err)?;
    c.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;").map_err(err)?;
    need(c.query_row("SELECT sqlite_source_id()",[],|r|r.get::<_,String>(0)).map_err(err)?==SOURCE_ID,"migration_sqlite_source")?;Ok(c)
}
fn cold_source(admission:&MigrationAdmission)->NativeResult<()> {
    admission.check_legacy_source()?;
    // A nonempty original WAL is first checkpointed by its original owner
    // through the separately reserved /1 maintenance path. Immutable opening
    // must never silently omit committed WAL frames or recover a hot journal.
    match fs::symlink_metadata(admission.source().join("broker.sqlite3-wal")) {
        Ok(m)=>need(m.len()==0,"migration_source_checkpoint_required")?,
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),Err(e)=>return Err(err(e)),
    }
    match File::open(admission.source().join("broker.sqlite3-journal")) {
        Ok(mut f)=>{let mut bytes=[0u8;8];let n=f.read(&mut bytes).map_err(err)?;
            need(bytes[..n].iter().all(|b|*b==0),"migration_source_recovery_required")?;},
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),Err(e)=>return Err(err(e)),
    }
    admission.check_legacy_source()
}
fn verified_source(admission:&MigrationAdmission)->NativeResult<(Connection,Record,RecoveryFloor,Value,DomainState)> {
    cold_source(admission)?;
        let v=admission.value();let broker=Record::from_value(v["owner"].clone(),"component")?;
        let floor=archive_access::floor(&v["source"]["floor"])?;
        let mut source=immutable(&admission.source().join("broker.sqlite3"))?;
        need(check_schema_for_format(&source,Some(false))?==2,"migration_legacy_schema")?;
        check_identity(&source,admission.source(),"active")?;
        let (rows,payload):(i64,i64)=source.query_row(
            "SELECT count(*),coalesce(sum(length(image)),0) FROM history",[],|r|Ok((r.get(0)?,r.get(1)?))).map_err(err)?;
        need(rows>=0 && payload>=0 && rows as u64==floor.revision.checked_add(1).ok_or("migration_measured_bounds")?
            && rows as u64<=uint(&v["eligibility"]["max_history_rows"])?
            && payload as u64<=uint(&v["eligibility"]["max_history_payload_bytes"])?,"migration_measured_bounds")?;
        let proof=history_archive::prove(&mut source,&broker,&floor)?;
        let state=recover_replay(&mut source,Some((&broker,&floor)),true)?.state;
        admission.check_legacy_source()?;
        Ok((source,broker,floor,proof,state))
}
fn names(path:&Path)->NativeResult<BTreeSet<String>> {
    fs::read_dir(path).map_err(err)?.map(|e|e.map_err(err)?.file_name().into_string()
        .map_err(|_|"migration_archive_preparation_changed".into())).collect()
}
fn preparation_layout(admission:&MigrationAdmission)->NativeResult<()> {
    let a=&admission.value()["archive"];let original=admission.archive().join("original");
    let m=fs::symlink_metadata(&original).map_err(err)?;
    need(m.is_dir() && !m.file_type().is_symlink() && m.uid()==rustix::process::geteuid().as_raw()
        && m.mode()&0o7777==0o700 && pin(&m)==a["original_preparation_root"]
        && fs::canonicalize(&original).map_err(err)?==original,"migration_archive_preparation_changed")?;
    let originals=admission.value()["source"]["files"].as_object().ok_or("migration_source_files")?;
    let mut files=BTreeSet::from(["FORMAT".into(),"writer.lock".into(),"broker.sqlite3".into(),"broker.sqlite3-journal".into()]);
    files.extend(originals.keys().map(|name|format!("original/{name}")));
    need(a["prepared_files"].as_object().ok_or("migration_archive_preparation")?.keys().cloned().collect::<BTreeSet<_>>()==files
        && names(admission.archive())?==BTreeSet::from(["FORMAT".into(),"writer.lock".into(),"broker.sqlite3".into(),"broker.sqlite3-journal".into(),"original".into()])
        && names(&original)?==originals.keys().cloned().collect(),"migration_archive_preparation_changed")
}
struct PreparedFiles<'a> {admission:&'a MigrationAdmission,files:BTreeMap<String,File>}
impl<'a> PreparedFiles<'a> {
    fn open(admission:&'a MigrationAdmission)->NativeResult<Self> {
        admission.check_materialization()?;let a=&admission.value()["archive"];
        let expected=a["prepared_files"].as_object().ok_or("migration_archive_preparation")?;
        let mut names=BTreeSet::from(["FORMAT".into(),"writer.lock".into(),"broker.sqlite3".into(),"broker.sqlite3-journal".into()]);
        for name in admission.value()["source"]["files"].as_object().ok_or("migration_source_files")?.keys() {
            names.insert(format!("original/{name}"));
        }
        need(expected.keys().cloned().collect::<BTreeSet<_>>()==names,"migration_archive_preparation")?;
        let mut files=BTreeMap::new();
        for name in names {
            let file=File::from(rustix::fs::open(admission.archive().join(&name),
                rustix::fs::OFlags::RDWR|rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::CLOEXEC|rustix::fs::OFlags::NONBLOCK,
                rustix::fs::Mode::empty()).map_err(err)?);
            let m=file.metadata().map_err(err)?;
            need(m.is_file() && m.nlink()==1 && m.uid()==rustix::process::geteuid().as_raw()
                && m.mode()&0o7777==0o600 && pin(&m)==expected[&name],"migration_archive_preparation_changed")?;
            files.insert(name,file);
        }
        let out=Self{admission,files};out.check()?;Ok(out)
    }
    fn check(&self)->NativeResult<()> {
        self.admission.check_materialization()?;let a=&self.admission.value()["archive"];
        match fs::symlink_metadata(Path::new(text(&a["manifest_path"])?)) {
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),
            _=>return Err("migration_archive_already_sealed".into()),
        }
        preparation_layout(self.admission)?;
        for (name,file) in &self.files {
            let named=fs::symlink_metadata(self.admission.archive().join(name)).map_err(err)?;let held=file.metadata().map_err(err)?;
            need(named.is_file() && named.nlink()==1 && held.nlink()==1 && pin(&held)==a["prepared_files"][name]
                && pin(&named)==pin(&held),"migration_archive_preparation_changed")?;
        }
        need(fs::read(self.admission.archive().join("FORMAT")).map_err(err)?==archive_access::FORMAT
            && self.files["writer.lock"].metadata().map_err(err)?.len()==0,"migration_archive_preparation_changed")
    }
    fn manifest(&self,broker:&Record,floor:&RecoveryFloor,expected_proof:&Value)->NativeResult<Value> {
        self.check()?;
        let mut header=[0u8;8];let mut journal=self.files["broker.sqlite3-journal"].try_clone().map_err(err)?;
        journal.seek(SeekFrom::Start(0)).map_err(err)?;let n=journal.read(&mut header).map_err(err)?;
        need(header[..n].iter().all(|b|*b==0),"migration_archive_journal_pending")?;
        let mut c=immutable(&self.admission.archive().join("broker.sqlite3"))?;
        check_identity(&c,self.admission.archive(),"backup")?;
        let proof=history_archive::prove(&mut c,broker,floor)?;
        need(proof==*expected_proof,"migration_archive_logical_mapping")?;
        let mut inventory=serde_json::Map::new();
        for (name,file) in &self.files {
            let mut copy=file.try_clone().map_err(err)?;copy.seek(SeekFrom::Start(0)).map_err(err)?;
            let m=file.metadata().map_err(err)?;let digest=climax_ipc::production::snapshot_stream(&mut copy,None,m.len())?;
            if let Some(original)=name.strip_prefix("original/") {
                let expected=&self.admission.value()["source"]["files"][original];
                need(digest==expected["sha256"] && m.len()==uint(&expected["identity"]["bytes"])?,"migration_original_bytes")?;
            }
            // This is an unsealed report. Root must perform and independently
            // verify this custody change; M3 checks actual root/0444 identities.
            inventory.insert(name.clone(),json!({"identity":{"dev":m.dev(),"ino":m.ino(),"uid":0,"gid":0,
                "mode":0o100444,"links":1,"bytes":m.len()},"sha256":digest}));
        }
        let root=fs::metadata(self.admission.archive()).map_err(err)?;self.check()?;
        Ok(json!({"schema":ARCHIVE_MANIFEST,"transaction_id":self.admission.value()["transaction_id"],"owner":broker.value(),
            "source":self.admission.value()["source"],"history":proof,"root":{"path":self.admission.archive(),"dev":root.dev(),"ino":root.ino()},"files":inventory}))
    }
    fn initially_empty(&self)->NativeResult<()> {
        for (name,file) in &self.files {if name!="FORMAT" {need(file.metadata().map_err(err)?.len()==0,"migration_archive_unknown_partial")?;}}
        self.check()
    }
    fn materialize(&mut self,source:&Connection,broker:&Record,floor:&RecoveryFloor,proof:&Value)->NativeResult<Value> {
        self.check()?;
        // Only a known original consuming transfer may return here after
        // interruption. All overwritten bytes are unsealed derivatives of the
        // fully authenticated, still-pinned source; no source or sealed archive
        // is writable through these descriptors.
        for (name,expected) in self.admission.value()["source"]["files"].as_object().ok_or("migration_source_files")? {
            let path=self.admission.source().join(name);
            let mut input=File::from(rustix::fs::open(&path,rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty()).map_err(err)?);
            let output=self.files.get_mut(&format!("original/{name}")).ok_or("migration_archive_preparation")?;
            output.set_len(0).map_err(err)?;output.seek(SeekFrom::Start(0)).map_err(err)?;
            let count=climax_ipc::production::snapshot_stream(&mut input,Some(output),uint(&expected["identity"]["bytes"])?)?;
            need(count==expected["sha256"],"migration_original_bytes")?;
            output.sync_all().map_err(err)?;
            #[cfg(test)] archive_edge("archive_original_copy");
        }
        self.check()?;
        for name in ["broker.sqlite3-journal","broker.sqlite3"] {
            let file=self.files.get_mut(name).ok_or("migration_archive_preparation")?;
            file.set_len(0).map_err(err)?;file.sync_all().map_err(err)?;
        }
        #[cfg(test)] archive_edge("archive_before_backup");
        let mut target=Connection::open_with_flags(self.admission.archive().join("broker.sqlite3"),
            OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NOFOLLOW|OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(err)?;
        // Normal durable SQLite journaling in the exact native-owned
        // preparation directory. The precreated persistent journal is retained
        // and sealed with its cold zero header; root changes custody only after
        // this original writer has closed and full replay has succeeded.
        target.execute_batch("PRAGMA journal_mode=PERSIST; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF; PRAGMA mmap_size=0;")
            .map_err(|e|format!("migration_archive_configuration_{}",e.sqlite_error().map_or(-1,|s|s.extended_code)))?;
        need(target.query_row("PRAGMA journal_mode",[],|r|r.get::<_,String>(0)).map_err(err)?=="persist","migration_archive_journal_profile")?;
        {
            let backup=rusqlite::backup::Backup::new(source,&mut target).map_err(|e|format!("migration_archive_backup_open_{}",e.sqlite_error().map_or(-1,|s|s.extended_code)))?;
            need(matches!(backup.step(-1).map_err(|e|format!("migration_archive_backup_step_{}",e.sqlite_error().map_or(-1,|s|s.extended_code)))?,rusqlite::backup::StepResult::Done),"migration_archive_backup_incomplete")?;
        }
        #[cfg(test)] archive_edge("archive_backup_complete");
        // Backup copies the source database header, including its WAL mode.
        // Restore the archive's persistent rollback profile before changing
        // identity; otherwise the change may survive only in a temporary WAL.
        target.execute_batch("PRAGMA journal_mode=PERSIST; PRAGMA synchronous=FULL;").map_err(err)?;
        need(target.query_row("PRAGMA journal_mode",[],|r|r.get::<_,String>(0)).map_err(err)?=="persist",
            "migration_archive_journal_profile")?;
        #[cfg(test)] archive_edge("archive_profile_restored");
        target.execute("UPDATE identity SET binding=?1,container_id='backup',mode='backup' WHERE singleton=1",
            [binding(self.admission.archive())?]).map_err(|e|format!("migration_archive_identity_{}",e.sqlite_error().map_or(-1,|s|s.extended_code)))?;
        #[cfg(test)] archive_edge("archive_identity_complete");
        need(history_archive::prove(&mut target,broker,floor)?==*proof,"migration_archive_logical_mapping")?;
        target.close().map_err(|(_,e)|err(e))?;
        for file in self.files.values(){file.sync_all().map_err(err)?;}
        File::open(self.admission.archive().join("original")).map_err(err)?.sync_all().map_err(err)?;
        File::open(self.admission.archive()).map_err(err)?.sync_all().map_err(err)?;
        #[cfg(test)] archive_edge("archive_durable");
        self.manifest(broker,floor,proof)
    }
}
#[cfg(test)]
fn archive_edge(stage:&str) {
    if std::env::var_os("CLIMAX_CHECKPOINT_ARM").is_some_and(|p|Path::new(&p).is_file()){super::fault(stage);}
}
// Integrated API-error cuts complement the capacity primitive's actual I/O
// interception tests. These do not consume host capacity or impersonate fsync.
#[cfg(test)]
fn allocation_edge(stage:&str)->NativeResult<()> {
    if std::env::var_os("CLIMAX_CHECKPOINT_ARM").is_some_and(|p|Path::new(&p).is_file())
        && std::env::var("CLIMAX_SQLITE_CRASH").as_deref()==Ok(stage) {
        let errno=match std::env::var("CLIMAX_SQLITE_FAILURE").as_deref() {
            Ok("EIO")=>Some(rustix::io::Errno::IO),Ok("ENOSPC")=>Some(rustix::io::Errno::NOSPC),Ok("EDQUOT")=>Some(rustix::io::Errno::DQUOT),_=>None,
        };
        if let Some(errno)=errno{return Err(err(std::io::Error::from_raw_os_error(errno.raw_os_error())));}
        super::fault(stage);
    }
    Ok(())
}
impl SqliteStore {

    /// Full-history source observation before allocating migration capacity.
    /// This owns no writable connection and does not open the reservation book.
    /// A false result retains the original pending owners for legacy recovery;
    /// it is never converted into a successful terminal or activation fact.
    pub fn inspect_migration_source(admission:&MigrationAdmission)->NativeResult<Value> {
        admission.check_legacy_source()?;
        let (_source,_broker,_floor,proof,state)=verified_source(admission)?;
        let v=admission.value();
        let image=codec::encode(&state)?.len() as u64;
        let pending=crate::output_collection::completion_obligations(&state)?;
        let quiescent=migration_import::activation_quiescent(&state);
        let within=image<=uint(&v["eligibility"]["max_current_image_bytes"])?;
        admission.check_legacy_source()?;
        Ok(json!({"schema":"climax.broker-migration-source-inspection/1",
            "transaction_id":v["transaction_id"],"owner":v["owner"],"source":v["source"],
            "source_history":proof,"current_image_bytes":image,
            "completion_obligations":pending,"activation_quiescent":quiescent,
            "within_measured_image_bound":within,"safe_to_convert":quiescent && within}))
    }
    /// Test-only stopped-source eligibility probe. No allocation or conversion.
    #[cfg(test)]
    pub(crate) fn verify_retained_migration_eligibility(admission:&MigrationAdmission)->NativeResult<Value> {
        need(admission.stage()=="allocation","migration_capacity_stage")?;
        // Fail closed rather than silently taking the primitive fixture fallback.
        let mediation=climax_ipc::migration::MigrationMediation::open(admission)?;
        let book=super::migration_capacity::MigrationBook::open(admission,true)?;
        need(matches!(&book,super::migration_capacity::MigrationBook::Mediated(_)),"shared_eligibility_requires_mediation")?;
        let (_source,_broker,_floor,proof,state)=verified_source(admission)?;
        migration_import::eligibility(admission,&book,&state)?;
        let mut receipts=serde_json::Map::new();
        for (id,row) in admission.value()["eligibility"]["owners"].as_object().ok_or("migration_completion_obligations")? {
            let original=&row["original"];let retained=book.lookup(original)?;
            // Eligibility above verified the original admission and any retired credit.
            // Report the authenticated ledger row, including its historical retirement.
            receipts.insert(id.clone(),json!({"original":original,
                "admission_sha256":hash(&climax_contracts::canonical::canonical(&book.admission_receipt(original)?)?),
                "retained_sha256":hash(&climax_contracts::canonical::canonical(&retained)?)}));
        }
        admission.check_legacy_source()?;mediation.check()?;
        Ok(json!({"schema":"climax.shared-retained-eligibility-test/1","policy":book.policy_reference()?,
            "source_history":proof,"state_sha256":hash(&codec::encode(&state)?),"owners":receipts,
            "completion_obligations":crate::output_collection::completion_obligations(&state)?,
            "activation_quiescent":migration_import::activation_quiescent(&state),
            "mediated":true,"eligibility":true,"allocated":false,"converted":false}))
    }
    /// Allocate migration completion capacity while the original /1 and empty
    /// derivatives remain fenced. This uses a distinct immutable preflight;
    /// no placeholder admission digest or native write capability is accepted.
    pub fn reserve_migration_capacity(admission:&MigrationAdmission)->NativeResult<Value> {
        let book=super::migration_capacity::MigrationBook::open(admission,true)?;
        let v=admission.value();
        let (_source,_broker,_floor,proof,state)=verified_source(admission)?;
        migration_import::eligibility(admission,&book,&state)?;
        let original=&v["capacity"]["original"];
        let profile_name=text(&v["capacity"]["profile"])?;
        let profile=book.qualified_profile(profile_name)?;
        need(profile["route"]=="migration","migration_capacity_profile")?;
        let parts=profile["parts"].as_array().ok_or("capacity_parts")?;
        let domains=parts.iter().map(|p|text(&p["store"]).map(str::to_owned)).collect::<NativeResult<BTreeSet<_>>>()?;
        let isolated=BTreeSet::from(["archive".into(),"candidate".into(),"inspection".into()]);
        let mut shared_floor=isolated.clone();shared_floor.insert("broker".into());
        need(parts.len()==domains.len() && (domains==isolated || domains==shared_floor),"migration_capacity_profile")?;
        // Empty derivatives are independently checked before allocation. Never
        // bless an already modified candidate or a partially copied archive.
        preparation_layout(admission)?;
        need(names(admission.candidate())?==BTreeSet::from(["FORMAT".into(),"writer.lock".into(),"broker.sqlite3".into()]),
            "migration_candidate_not_empty")?;
        need(fs::metadata(admission.candidate().join("broker.sqlite3")).map_err(err)?.len()==0,
            "migration_candidate_not_empty")?;
        for name in v["archive"]["prepared_files"].as_object().ok_or("migration_archive_preparation")?.keys() {
            let path=admission.archive().join(name);let m=fs::symlink_metadata(&path).map_err(err)?;
            need(m.is_file() && !m.file_type().is_symlink() && m.nlink()==1 && m.uid()==rustix::process::geteuid().as_raw()
                && m.mode()&0o7777==0o600 && pin(&m)==v["archive"]["prepared_files"][name]
                && (if name=="FORMAT" {fs::read(&path).map_err(err)?==archive_access::FORMAT} else {m.len()==0}),
                "migration_archive_preparation_changed")?;
        }
        let raw=v["source"]["files"].as_object().ok_or("migration_source_files")?.values()
            .try_fold(0u64,|n,f|n.checked_add(uint(&f["identity"]["bytes"])?).ok_or_else(||"migration_archive_bounds".to_owned()))?;
        let archive_min=raw.checked_add(uint(&v["source"]["files"]["broker.sqlite3"]["identity"]["bytes"])?)
            .and_then(|n|n.checked_add(65536)).ok_or("migration_archive_bounds")?;
        let mut usage=json!({});
        for part in parts {
            let name=text(&part["store"])?;
            let minimum=match name {
                "archive"=>archive_min,
                // This is only an early impossibility check. The immutable
                // measured profile must cover actual SQLite/WAL/import peaks.
                "candidate"=>(codec::encode(&state)?.len() as u64).checked_add(65536).ok_or("migration_candidate_bounds")?,
                "inspection"=>131072,
                "broker"=>65536,
                _=>return Err("migration_capacity_profile".into()),
            };
            need(uint(&part["bytes"])?>=minimum
                && (name!="candidate" || uint(&part["inodes"])?>=4)
                && (!matches!(name,"inspection"|"broker") || uint(&part["inodes"])?>=1),"migration_capacity_insufficient")?;
            usage[name]=if name=="broker" {
                crate::production::capacity::usage(&state,&v["source"]["floor"],codec::encode(&state)?.len(),
                    &book.qualified_limits(name)?)?
            } else {json!({"used":{"events":0,"attempts":0,"exchanges":0},
                "limits":book.qualified_limits(name)?,
                "floor_sha256":hash(&climax_contracts::canonical::canonical(&proof)?)})};
        }
        admission.check_legacy_source()?;
        #[cfg(test)] allocation_edge("allocation_before_intent")?;
        let row=book.begin(original,profile_name,&usage)?;
        #[cfg(test)] allocation_edge("allocation_intent")?;
        need(row["native_binding"]==usage,"migration_allocation_usage_changed")?;
        if row["state"]!="admitted" {
            need(row["state"]=="intent" || row["state"]=="allocated","migration_allocation_recovery_required")?;
            // Source-qualified policy order is stable across original retries;
            // the one book gate spans every participating mount.
            for part in parts {
                book.allocate_part(original,text(&part["store"])?)?;
                #[cfg(test)] allocation_edge(match text(&part["store"])? {
                    "candidate"=>"allocation_candidate","archive"=>"allocation_archive",
                    "inspection"=>"allocation_inspection","broker"=>"allocation_broker_floor",_=>unreachable!(),
                })?;
            }
            book.admit(original,&usage)?;
            #[cfg(test)] allocation_edge("allocation_admitted")?;
        }
        let receipt=book.admission_receipt(original)?;
        #[cfg(test)] allocation_edge("allocation_receipt")?;
        admission.check_legacy_source()?;
        Ok(json!({"schema":"climax.broker-migration-allocation/1","transaction_id":v["transaction_id"],
            "source_history":proof,"policy":book.policy_reference()?,"original":original,
            "admission":receipt,"admission_sha256":hash(&climax_contracts::canonical::canonical(&receipt)?)}))
    }
    /// Return a complete unsealed M2 manifest to the original root installer.
    /// Caller owns the archive-lease OFD and seals these exact inodes before
    /// publishing the manifest. No format, floor or active path is selected.
    pub fn prepare_migration_archive(admission:&MigrationAdmission)->NativeResult<Value> {
        admission.check_materialization()?;let v=admission.value();
        let (source,broker,floor,proof,state)=verified_source(admission)?;
        let book=super::migration_capacity::MigrationBook::open(admission,false)?;migration_import::eligibility(admission,&book,&state)?;
        let original=&v["capacity"]["original"];
        let write_digest=hash(&climax_contracts::canonical::canonical(&json!({"stage":"M2","intent":v}))?);
        book.verify_native_store(original,"archive",admission.archive(),broker.value())?;
        let _lease=admission.archive_lease()?;
        let mut prepared=PreparedFiles::open(admission)?;
        let record=book.lookup(original)?;
        let proof_for=|manifest:&Value|->NativeResult<Value> {
            Ok(json!({"original":original,"floor_sha256":hash(&climax_contracts::canonical::canonical(&v["source"]["floor"])?),
                "receipt_sha256":hash(&climax_contracts::canonical::canonical(manifest)?),"outcome":"pending"}))
        };
        if record["state"]=="consuming" || record["state"]=="recovery_held" {
            book.recover_storage_write_bound(original,"archive",Some(&write_digest),|_|{
                let manifest=match prepared.manifest(&broker,&floor,&proof) {Ok(m)=>m,Err(_)=>prepared.materialize(&source,&broker,&floor,&proof)?};
                Ok((manifest.clone(),proof_for(&manifest)?))
            })
        } else {
            need(record["state"]=="admitted","migration_archive_reservation_required")?;
            if let Ok(manifest)=prepared.manifest(&broker,&floor,&proof){return Ok(manifest);}
            prepared.initially_empty()?;
            let part=record["parts"].as_array().ok_or("capacity_parts")?.iter().find(|p|p["store"]=="archive").ok_or("capacity_part")?;
            let raw=v["source"]["files"].as_object().ok_or("migration_source_files")?.values()
                .try_fold(0u64,|n,f|n.checked_add(uint(&f["identity"]["bytes"])?).ok_or_else(||"migration_archive_bounds".to_owned()))?;
            let needed=raw.checked_add(uint(&v["source"]["files"]["broker.sqlite3"]["identity"]["bytes"])?)
                .and_then(|n|n.checked_add(65536)).ok_or("migration_archive_bounds")?;
            need(uint(&part["remaining"] )?>=needed,"migration_archive_reserve_insufficient")?;
            book.write_bound(original,"archive",uint(&part["remaining"] )?,0,Some(&write_digest),||prepared.materialize(&source,&broker,&floor,&proof))
        }
    }
}
