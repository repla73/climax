//! Bounded /1 WAL maintenance, never history compaction or format conversion.
//! The caller retains the original independently protected floor; the shared
//! reservation gate covers checkpoint allocation and its accounting barrier.
use super::*;
use serde_json::{Value,json};
use climax_ipc::{Result as NativeResult,need,err};

fn identity(m:&fs::Metadata)->Value {json!([m.dev(),m.ino(),m.uid(),m.gid(),m.mode(),m.nlink()])}
fn pins(path:&Path)->NativeResult<Value> {
    climax_ipc::private_root(path)?;
    let root=fs::symlink_metadata(path).map_err(err)?;
    need(root.is_dir() && !root.file_type().is_symlink() && fs::canonicalize(path).map_err(err)?==path,"legacy_checkpoint_custody")?;
    let mut files=serde_json::Map::new();
    for name in ["FORMAT","writer.lock","broker.sqlite3","broker.sqlite3-wal","broker.sqlite3-shm"] {
        let p=path.join(name);
        match fs::symlink_metadata(&p) {
            Ok(m)=>{
                need(m.is_file() && !m.file_type().is_symlink() && m.nlink()==1
                    && m.uid()==root.uid() && m.mode()&0o022==0,"legacy_checkpoint_custody")?;
                files.insert(name.into(),identity(&m));
            },
            Err(e) if e.kind()==std::io::ErrorKind::NotFound && ["broker.sqlite3-wal","broker.sqlite3-shm"].contains(&name)=>(),
            Err(e)=>return Err(err(e)),
        }
    }
    Ok(json!({"root":identity(&root),"files":files,"format":hash(&fs::read(path.join("FORMAT")).map_err(err)?)}))
}
fn wal_bytes(path:&Path)->NativeResult<u64> {
    match fs::symlink_metadata(path.join("broker.sqlite3-wal")) {
        Ok(m)=>Ok(m.len()),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(0),Err(e)=>Err(err(e)),
    }
}
impl SqliteStore {
    pub(crate) fn limit_legacy_database(&self,maximum:Option<u64>)->NativeResult<()> {
        need(!self.is_checkpoint() && maximum.is_some(),"legacy_database_unqualified")?;
        climax_helper::capacity::limit_broker_legacy_database(&self.conn,maximum).map_err(err)
    }
    /// Explicit original-owner maintenance only. `peak` must come from the
    /// source-qualified measured route profile and cover all current WAL bytes.
    /// Busy/incomplete checkpoints or lost accounting leave this owner closed.
    pub fn maintain_legacy(&mut self,independent:&RecoveryFloor,book:&climax_ipc::completion_capacity::Book,
        original:&Value,peak:u64,mut check_independent_floor:impl FnMut()->NativeResult<()>)->NativeResult<Value> {
        need(!self.poisoned.get() && !self.is_checkpoint(),"legacy_maintenance_required")?;
        let broker=self.snapshot()?.broker;
        book.verify_native_store(original,"broker",&self.path,broker.value())?;
        need(original["route"]=="maintenance","legacy_maintenance_reservation")?;
        check_independent_floor()?;
        let proof=history_archive::prove(&mut self.conn,&broker,independent)?;
        need(original["request_digest"]==hash(&climax_contracts::canonical::canonical(&proof)?),"legacy_maintenance_original")?;
        let bytes=wal_bytes(&self.path)?;
        if bytes==0 {
            check_independent_floor()?;
            return Ok(json!({"performed":false,"reason":"wal_empty","history":proof,"wal_before":0,"wal_after":0}));
        }
        need(peak>=bytes,"legacy_checkpoint_reserve_insufficient")?;
        let result=book.write(original,"broker",peak,|| self.legacy_checkpoint_core(independent,&proof,&mut check_independent_floor));
        if result.is_ok() {self.poisoned.set(false);} else {self.poisoned.set(true);}
        result
    }
    pub(crate) fn legacy_checkpoint_core(&mut self,independent:&RecoveryFloor,proof:&Value,
        check_independent_floor:&mut impl FnMut()->NativeResult<()>)->NativeResult<Value> {
        need(!self.poisoned.get() && !self.is_checkpoint(),"legacy_maintenance_required")?;
        check_independent_floor()?;
        let locking:String=self.conn.query_row("PRAGMA locking_mode",[],|r|r.get(0)).map_err(err)?;
        need(locking=="exclusive","legacy_checkpoint_writer_protocol")?;
        let before=pins(&self.path)?;let format=fs::read(self.path.join("FORMAT")).map_err(err)?;
        need(format==PRODUCTION || cfg!(test) && format==MARKER,"legacy_format_required")?;
        check_identity(&self.conn,&self.path,"active")?;
        need(identity(&self._lease.metadata().map_err(err)?)==before["files"]["writer.lock"],"legacy_writer_changed")?;
        self._lease.try_lock().map_err(|_|"legacy_writer_busy")?;
        let broker=self.snapshot()?.broker;
        need(history_archive::prove(&mut self.conn,&broker,independent)?==*proof,"legacy_history_changed")?;
        let before_wal=wal_bytes(&self.path)?;
        self.poisoned.set(true);
        let counts=self.checkpoint_unchecked()?;
        check_independent_floor()?;
        need(pins(&self.path)?==before && fs::read(self.path.join("FORMAT")).map_err(err)?==format,"legacy_checkpoint_custody")?;
        check_identity(&self.conn,&self.path,"active")?;
        let after=history_archive::prove(&mut self.conn,&broker,independent)?;
        need(after==*proof,"legacy_history_changed")?;
        let after_wal=wal_bytes(&self.path)?;need(after_wal==0,"legacy_checkpoint_incomplete")?;
        check_independent_floor()?;
        // The outer method clears poison only after the reservation ledger has
        // also fsynced its actual transferred/remaining physical allocation.
        Ok(json!({"performed":true,"history":after,"checkpoint":{"busy":counts.0,"frames":counts.1,"checkpointed":counts.2},
            "wal_before":before_wal,"wal_after":after_wal,"identity":before}))
    }
    pub(crate) fn acknowledge_legacy_maintenance(&self) {self.poisoned.set(false);}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    struct Fixture(PathBuf);
    impl Fixture {
        fn new()->Self {
            static NEXT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
            let root=std::env::temp_dir().join(format!("legacy-maintenance-{}-{}",std::process::id(),NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();Self(root)
        }
        fn store(&self)->SqliteStore {
            let c:Value=serde_json::from_str(include_str!("../../../../tests/conformance/climax/v1/corpus.json")).unwrap();
            let broker=Record::from_value(c["fixtures"]["plan"]["components"]["broker"].clone(),"component").unwrap();
            SqliteStore::create_synthetic(&self.0.join("broker"),broker,vec![],true).unwrap()
        }
    }
    impl Drop for Fixture {fn drop(&mut self){fs::remove_dir_all(&self.0).unwrap();}}
    #[test]
    fn real_legacy_checkpoint_keeps_every_history_row_original_floor_and_inode() {
        let f=Fixture::new();let mut store=f.store();let mut expected=vec![store.snapshot().unwrap()];
        for (revision,change) in [checkpoint::tests::reserve as fn(&mut DomainState)->Result<()>,checkpoint::tests::issue,
            |s|{s.operations.get_mut("operation-a").unwrap().cancel_requested=true;Ok(())}].into_iter().enumerate() {
            store.transaction(revision as u64,change).unwrap();expected.push(store.snapshot().unwrap());
        }
        for i in 3..15 {store.transaction(i,|s|{s.sequence()?;Ok(())}).unwrap();expected.push(store.snapshot().unwrap());}
        let pending=&expected.last().unwrap().operations["operation-a"];
        assert!(pending.cancel_requested && pending.attempts[0].receipt.is_none() && pending.settlement.is_none());
        let independent=store.floor().unwrap();let before=store.legacy_history_proof(&independent).unwrap();
        let original=pins(&store.path).unwrap();assert!(wal_bytes(&store.path).unwrap()>0);
        let report=store.legacy_checkpoint_core(&independent,&before,&mut ||Ok(())).unwrap();
        assert_eq!(report["history"],before);assert_eq!(report["wal_after"],0);assert_eq!(pins(&store.path).unwrap(),original);
        assert!(store.snapshot().is_err(),"accounting acknowledgement is still required");
        for (i,state) in expected.iter().enumerate() {assert_eq!(history_archive::revision(&mut store.conn,&state.broker,&independent,&before,i as u64).unwrap(),*state);}
    }
    #[test]
    fn independently_changed_floor_and_busy_reader_never_report_maintenance_success() {
        let f=Fixture::new();let mut store=f.store();store.transaction(0,|s|{s.sequence()?;Ok(())}).unwrap();
        let floor=store.floor().unwrap();let proof=store.legacy_history_proof(&floor).unwrap();
        let mut checks=0;
        let result=store.legacy_checkpoint_core(&floor,&proof,&mut ||{checks+=1;if checks==2 {Err("independent_floor_changed".into())} else {Ok(())}});
        assert_eq!(result.unwrap_err(),"independent_floor_changed");assert!(store.snapshot().is_err());
        drop(store);
        let f2=Fixture::new();let mut store=f2.store();store.transaction(0,|s|{s.sequence()?;Ok(())}).unwrap();
        let reader=Connection::open_with_flags(store.path.join("broker.sqlite3"),OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        reader.busy_timeout(Duration::from_millis(20)).unwrap();
        assert!(reader.execute_batch("BEGIN; SELECT count(*) FROM history;").is_err(),"qualified exclusive owner excludes a competing reader");
        let _=reader.execute_batch("ROLLBACK");drop(reader);
        // Deliberate fixture-only downgrade exposes SQLite's real BUSY boundary;
        // the qualified maintenance entry must itself reject this protocol.
        // EXCLUSIVE chosen before WAL access retains an in-process WAL index;
        // leave WAL first so this isolated fixture can actually select NORMAL.
        store.conn.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA locking_mode=NORMAL; PRAGMA journal_mode=WAL; BEGIN; SELECT count(*) FROM history; COMMIT;").unwrap();
        let reader=Connection::open_with_flags(store.path.join("broker.sqlite3"),OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        reader.execute_batch("BEGIN; SELECT count(*) FROM history;").unwrap();
        store.transaction(1,|s|{s.sequence()?;Ok(())}).unwrap();
        let floor=store.floor().unwrap();let proof=store.legacy_history_proof(&floor).unwrap();
        assert_eq!(store.legacy_checkpoint_core(&floor,&proof,&mut ||Ok(())).unwrap_err(),"legacy_checkpoint_writer_protocol");
        assert!(store.checkpoint().is_err());assert!(store.snapshot().is_err());
        reader.execute_batch("ROLLBACK").unwrap();drop(reader);
    }
    #[test]
    #[ignore="bounded >64 MiB legacy history profile; explicit fixture runner required"]
    fn legacy_large_history_checkpoint_and_quota_preserve_original_recovery() {
        let f=Fixture::new();
        let c:Value=serde_json::from_str(include_str!("../../../../tests/conformance/climax/v1/corpus.json")).unwrap();
        let broker=Record::from_value(c["fixtures"]["plan"]["components"]["broker"].clone(),"component").unwrap();
        let empty=MemoryStore::new(broker.clone(),vec![],true).unwrap().snapshot().unwrap();
        let sample=MemoryStore::new(broker.clone(),vec![checkpoint::tests::profile_claim(0)],true).unwrap().snapshot().unwrap();
        let unit=codec::encode(&sample).unwrap().len()-codec::encode(&empty).unwrap().len()+1;
        let count=(2*1024*1024-codec::encode(&empty).unwrap().len())/unit;
        let path=f.0.join("broker");
        let mut store=SqliteStore::create_format(&path,broker.clone(),
            (0..count).map(checkpoint::tests::profile_claim).collect(),true,PRODUCTION).unwrap();
        let marker=marker_bytes(&path).unwrap();let original_identity=pins(&path).unwrap();
        // The 96 MiB SQLite ceiling is a test limit, not a proposed production
        // profile. It bounds this isolated fixture without filling its volume.
        climax_helper::capacity::limit_broker_legacy_database(&store.conn,Some(96*1024*1024)).unwrap();
        let start=std::time::Instant::now();
        store.transaction(0,checkpoint::tests::reserve).unwrap();
        store.transaction(1,checkpoint::tests::issue).unwrap();
        store.transaction(2,|s|{s.operations.get_mut("operation-a").unwrap().cancel_requested=true;Ok(())}).unwrap();
        for revision in 3..36 {store.transaction(revision,|s|{s.sequence()?;Ok(())}).unwrap();}
        let write_ms=start.elapsed().as_secs_f64()*1000.0;
        let expected=store.snapshot().unwrap();let floor=store.floor().unwrap();
        let pending=&expected.operations["operation-a"];
        assert!(pending.cancel_requested && pending.attempts[0].receipt.is_none() && pending.settlement.is_none());
        assert!(!expected.update_quiescent());
        let proof_start=std::time::Instant::now();
        let history=store.legacy_history_proof(&floor).unwrap();
        let history_ms=proof_start.elapsed().as_secs_f64()*1000.0;
        assert_eq!(history["history"]["row_count"],37);
        assert!(history["history"]["payload_bytes"].as_u64().unwrap()>64*1024*1024);
        let before_wal=wal_bytes(&path).unwrap();assert!(before_wal<96*1024*1024);
        let checkpoint_start=std::time::Instant::now();
        let report=store.legacy_checkpoint_core(&floor,&history,&mut ||Ok(())).unwrap();
        let checkpoint_ms=checkpoint_start.elapsed().as_secs_f64()*1000.0;
        assert_eq!(report["history"],history);assert_eq!(report["wal_after"],0);
        let database=path.join("broker.sqlite3").metadata().unwrap().len();
        assert!(database>64*1024*1024 && database<96*1024*1024);
        assert_eq!(pins(&path).unwrap(),original_identity);
        drop(store);
        assert!(SqliteStore::inspect_checkpoint_production(&path,&broker,&floor).is_err());
        let inspect_start=std::time::Instant::now();
        let inspected=SqliteStore::inspect_production(&path,&broker,&floor).unwrap();
        assert_eq!(inspected.snapshot(),&expected);assert_eq!(inspected.floor(),&floor);inspected.check().unwrap();
        let inspection_ms=inspect_start.elapsed().as_secs_f64()*1000.0;drop(inspected);
        let restart_start=std::time::Instant::now();
        let mut reopened=SqliteStore::open_inner(&path,&broker,&floor,||Ok(()),false,None,Some(96*1024*1024)).unwrap();
        assert_eq!(reopened.snapshot().unwrap(),expected);
        let restart_ms=restart_start.elapsed().as_secs_f64()*1000.0;
        assert_eq!(reopened.legacy_history_proof(&floor).unwrap(),history);
        // Logical SQLite exhaustion, not filesystem exhaustion. No additional
        // native effect is issued. A failure must retain the old original.
        climax_helper::capacity::limit_broker_legacy_database(&reopened.conn,Some(database)).unwrap();
        assert!(reopened.transaction(floor.revision,|s|{s.sequence()?;Ok(())}).is_err());
        assert!(reopened.snapshot().is_err());drop(reopened);
        let original=SqliteStore::inspect_production(&path,&broker,&floor).unwrap();
        assert_eq!(original.snapshot(),&expected);assert_eq!(original.floor(),&floor);drop(original);
        let mut recovered=SqliteStore::open_inner(&path,&broker,&floor,||Ok(()),false,None,Some(96*1024*1024)).unwrap();
        assert_eq!(recovered.legacy_history_proof(&floor).unwrap(),history);
        let prior=history_archive::revision(&mut recovered.conn,&broker,&floor,&history,3).unwrap();
        assert_eq!(prior.operations["operation-a"],expected.operations["operation-a"]);
        assert_eq!(prior.claims,expected.claims);assert_eq!(marker_bytes(&path).unwrap(),marker);
        assert!(!path.join("QUARANTINE").exists());
        println!("LEGACY_LARGE_HISTORY {}",json!({"kind":"measured_bounded_fixture","history":history,
            "db_bytes":database,"wal_before":before_wal,"wal_after_checkpoint":0,"sqlite_test_ceiling":96*1024*1024,
            "write_36_ms":write_ms,"history_replay_ms":history_ms,"checkpoint_with_full_replay_ms":checkpoint_ms,
            "readonly_inspection_ms":inspection_ms,"restart_ms":restart_ms,
            "original_pending_t0_t1_cancel_and_retry_claims_preserved":true,"sqlite_full_original_recovery":true,
            "compact_reader_refused":true,"complete_history_equal":true,"live_stores_untouched":true,
            "legacy_image_over_16MiB":"unsupported_by_shared_codec","packaged_qualification":false}));
    }

}
