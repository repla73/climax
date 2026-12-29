//! /1 mode and requalification fixture with a real held reader and measured
//! inspection bounds. The separate native04 receipt covers physical grant refusal.
use super::*;
use std::io::{Read,ErrorKind};
use std::process::{Child,ChildStdin,ChildStderr,Stdio};
use climax_ipc::completion_capacity::{RuntimePolicy,LegacyRequalification};
const FRAME:usize=65536;

pub(super) fn inspector(state:&Path,broker:Record) {
    let floor_path=state.join("broker-floor.json");
    let floor=climax_ipc::production::load(&floor_path).unwrap();
    let floor_bytes=fs::read(&floor_path).unwrap();let floor_id=id(&floor_path);
    let independent=crate::production::minimum(&floor).unwrap();
    let held=SqliteStore::inspect_legacy_stopped(&state.join("broker"),&broker,&independent,139*1048576+64).unwrap();
    let seed:Value=serde_json::from_slice(&fs::read(state.join("legacy-seed.json")).unwrap()).unwrap();
    let maintained:Value=serde_json::from_slice(&fs::read(state.join("legacy-modes-maintained.json")).unwrap()).unwrap();
    let mut connection=Connection::open_with_flags("file:/mnt/capacity/state/broker/broker.sqlite3?immutable=1",
        OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_URI|OpenFlags::SQLITE_OPEN_NOFOLLOW).unwrap();
    connection.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;").unwrap();
    for (revision,expected) in seed["history_prefix"].as_array().unwrap().iter().enumerate() {
        let actual=history_archive::revision(&mut connection,&broker,&independent,&held.report["history"],revision as u64).unwrap();
        assert_eq!(climax_contracts::canonical::hex(&codec::encode(&actual).unwrap()),expected.as_str().unwrap());
    }
    let latest=history_archive::revision(&mut connection,&broker,&independent,&held.report["history"],2).unwrap();
    assert_eq!(climax_contracts::canonical::hex(&codec::encode(&latest).unwrap()),maintained["state_hex"]);
    assert_eq!(held.report["history"]["history"]["row_count"],3);drop(connection);held.check().unwrap();
    let report=json!({"inspection":held.report,"floor":floor,"floor_sha256":raw_digest(&canonical(&floor).unwrap()),
        "floor_identity":floor_id,"history_sha256":raw_digest(&canonical(&held.report["history"]).unwrap())});
    let stdin=std::io::stdin();let stderr=std::io::stderr();
    rustix::fs::fcntl_setfl(&stdin,rustix::fs::fcntl_getfl(&stdin).unwrap()|rustix::fs::OFlags::NONBLOCK).unwrap();
    rustix::fs::fcntl_setfl(&stderr,rustix::fs::fcntl_getfl(&stderr).unwrap()|rustix::fs::OFlags::NONBLOCK).unwrap();
    let mut input=stdin.lock();let mut output=stderr.lock();
    let deadline=std::time::Instant::now()+Duration::from_secs(180);
    for index in 0..32u8 {
        let mut command=[0u8;2];let mut offset=0;
        while offset<2 {assert!(std::time::Instant::now()<deadline,"inspector child lifetime");
            match input.read(&mut command[offset..]) {Ok(0)=>panic!("parent closed"),Ok(n)=>offset+=n,
                Err(e) if e.kind()==ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(5)),
                Err(e) if e.kind()==ErrorKind::Interrupted=>{},Err(e)=>panic!("child read: {e}")}}

        assert_eq!(command[1],index,"fixed inherited channel sequence");
        if command[0]==b'Q' {return;}
        assert_eq!(command[0],b'V');held.check().unwrap();
        assert_eq!(fs::read(&floor_path).unwrap(),floor_bytes);assert_eq!(id(&floor_path),floor_id);
        assert_eq!(climax_ipc::production::load(&floor_path).unwrap(),floor);
        let raw=canonical(&json!({"index":index,"report":report})).unwrap();assert!(raw.len()<FRAME);
        let mut frame=raw;frame.push(b'\n');let mut offset=0;
        while offset<frame.len() {assert!(std::time::Instant::now()<deadline,"inspector child lifetime");
            match output.write(&frame[offset..]) {Ok(0)=>panic!("parent closed"),Ok(n)=>offset+=n,
                Err(e) if e.kind()==ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(5)),
                Err(e) if e.kind()==ErrorKind::Interrupted=>{},Err(e)=>panic!("child write: {e}")}}

    }
    panic!("inspector command bound");
}
struct Inspector {child:Child,input:ChildStdin,output:ChildStderr,index:u8,report:Option<Value>,deadline:std::time::Instant}
impl Inspector {
    fn start(root:&Path,uid:u32,gid:u32)->Self {
        let mut child=Command::new("/usr/bin/setpriv").args(["--reuid",&uid.to_string(),"--regid",&gid.to_string(),"--clear-groups","--"])
            .arg(std::env::current_exe().unwrap()).args(["sqlite::capacity_runtime_tests::broker_capacity_runtime_child","--exact","--ignored","--nocapture","--test-threads=1"])
            .env_clear().env("PATH","/usr/bin:/bin").env("CLIMAX_ROOT_TEST_ROOT",root)
            .env("CLIMAX_BROKER_RUNTIME_PHASE","legacy-modes-inspector")
            .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
        let input=child.stdin.take().unwrap();let output=child.stderr.take().unwrap();
        let guarded=Self{input,output,child,index:0,report:None,deadline:std::time::Instant::now()+Duration::from_secs(180)};
        rustix::fs::fcntl_setfl(&guarded.input,rustix::fs::fcntl_getfl(&guarded.input).unwrap()|rustix::fs::OFlags::NONBLOCK).unwrap();
        rustix::fs::fcntl_setfl(&guarded.output,rustix::fs::fcntl_getfl(&guarded.output).unwrap()|rustix::fs::OFlags::NONBLOCK).unwrap();
        guarded
    }
    fn send(&mut self,command:u8) {
        let end=self.deadline.min(std::time::Instant::now()+Duration::from_secs(15));
        let frame=[command,self.index];let mut offset=0;
        while offset<frame.len() {
            assert!(std::time::Instant::now()<end,"inspector write deadline");
            match self.input.write(&frame[offset..]) {
                Ok(0)=>panic!("inspector write closed"),Ok(n)=>offset+=n,
                Err(e) if e.kind()==ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(5)),
                Err(e) if e.kind()==ErrorKind::Interrupted=>{},Err(e)=>panic!("inspector write: {e}"),
            }
        }
    }
    fn check(&mut self)->Value {
        assert!(self.index<31);self.send(b'V');
        let end=self.deadline.min(std::time::Instant::now()+Duration::from_secs(15));
        let mut raw=vec![];
        loop {
            assert!(std::time::Instant::now()<end,"inspector read deadline");
            let mut bytes=[0u8;4096];
            match self.output.read(&mut bytes) {
                Ok(0)=>panic!("inspector read closed"),Ok(n)=>{raw.extend_from_slice(&bytes[..n]);
                    assert!(raw.len()<=FRAME,"inspector frame bound");
                    if raw.contains(&b'\n'){assert_eq!(raw.iter().filter(|b|**b==b'\n').count(),1);break;}},
                Err(e) if e.kind()==ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(5)),
                Err(e) if e.kind()==ErrorKind::Interrupted=>{},Err(e)=>panic!("inspector read: {e}"),
            }
        }
        assert!(raw.len()<=FRAME&&raw.last()==Some(&b'\n'),"bounded inspector frame");
        let frame:Value=serde_json::from_slice(&raw).unwrap();assert_eq!(frame["index"],self.index);
        self.index+=1;let report=frame["report"].clone();
        if let Some(old)=&self.report {assert_eq!(&report,old);}else{self.report=Some(report.clone());}
        report
    }
    fn finish(mut self) {
        self.send(b'Q');let end=self.deadline.min(std::time::Instant::now()+Duration::from_secs(5));
        loop {if let Some(status)=self.child.try_wait().unwrap(){assert!(status.success());return;}
            assert!(std::time::Instant::now()<end,"inspector exit deadline");std::thread::sleep(Duration::from_millis(5));}
    }
}
impl Drop for Inspector {fn drop(&mut self){
    if self.child.try_wait().ok().flatten().is_none(){let _=self.child.kill();
        let end=std::time::Instant::now()+Duration::from_secs(5);
        while std::time::Instant::now()<end {if self.child.try_wait().ok().flatten().is_some(){return;}std::thread::sleep(Duration::from_millis(5));}
        // Never block holding Book indefinitely. Outer bounded cgroup cleanup
        // must verify/reap any kernel-stuck child and report incomplete cleanup.
        eprintln!("LEGACY_INSPECTOR_CLEANUP_INCOMPLETE");
    }
}}

pub(super) fn prepare_owner(state:&Path,broker:Record) {
    assert_held_reader_blocks_owner(state,&broker);
    let mut owner=Durable::open_capacity_checked(state,&broker,false,||Ok(())).unwrap();
    let seed_state=owner.snapshot().unwrap();assert_eq!(seed_state.revision(),1);
    let original=capacity::original(&seed_state.operations()["operation-a"]);
    let mut expected=seed_state.clone();checkpoint::tests::issue(&mut expected).unwrap();expected.revision+=1;
    // Corpus permit/consumption is a fixture input, not Broker issuance or an
    // executed workload. Durable and the helper perform actual grant accounting.
    owner.transaction(1,checkpoint::tests::issue).unwrap();
    let before=owner.snapshot().unwrap();assert_eq!(before,expected);
    let operation=&before.operations()["operation-a"];assert_eq!(capacity::original(operation),original);
    assert!(!migration_import::activation_quiescent(&before));
    assert_eq!(operation.attempts.len(),1);assert!(operation.attempts[0].consumption.is_some());
    assert!(operation.attempts[0].receipt.is_none()&&operation.attempts[0].settlement.is_none()&&operation.settlement.is_none());
    let floor=climax_ipc::production::load(&state.join("broker-floor.json")).unwrap();assert_eq!(floor["revision"],2);
    let reader=Connection::open_with_flags(state.join("broker/broker.sqlite3"),OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    reader.busy_timeout(Duration::from_millis(20)).unwrap();
    let refusal=reader.execute_batch("BEGIN; SELECT count(*) FROM history;").unwrap_err();
    assert!(matches!(refusal.sqlite_error_code(),Some(rusqlite::ErrorCode::DatabaseBusy|rusqlite::ErrorCode::DatabaseLocked)));
    if !reader.is_autocommit(){reader.execute_batch("ROLLBACK").unwrap();}assert!(reader.is_autocommit());drop(reader);
    let report=owner.maintain_legacy(||Ok(())).unwrap();assert_eq!(report["checkpoint"]["wal_after"],0);
    assert_eq!(owner.snapshot().unwrap(),before);assert_eq!(climax_ipc::production::load(&state.join("broker-floor.json")).unwrap(),floor);
    let observed=owner.storage_observation().unwrap();assert_eq!(observed["files"]["broker.sqlite3-wal"]["bytes"],0);
    assert_eq!(observed["history_rows"],3);drop(owner);
    let independent=crate::production::minimum(&floor).unwrap();
    let path=state.join("broker");
    let inspected=SqliteStore::inspect_legacy_stopped(&path,&broker,&independent,139*1048576+64).unwrap();
    let inventory_bytes=inspected.report["source"]["bytes"].as_u64().unwrap();
    assert!(inventory_bytes>1);
    let full_history_sha=raw_digest(&canonical(&inspected.report["history"]).unwrap());inspected.check().unwrap();drop(inspected);
    let limit=inventory_bytes-1;
    let refusal=SqliteStore::inspect_legacy_stopped(&path,&broker,&independent,limit).err().unwrap();
    assert_eq!(refusal,"legacy_inspection_bound");
    let files=[
        ("FORMAT",64),("writer.lock",0),("broker.sqlite3",checkpoint::DB_BYTES),
        ("broker.sqlite3-wal",checkpoint::WAL_BYTES),("broker.sqlite3-shm",1_048_576),
        ("offline-lease.json",1_048_576),("offline-lease.pending",1_048_576),
    ];
    let scratch_refusal=climax_ipc::production::ReadSnapshot::open_bounded(&path,"broker.sqlite3",&files,limit).err().unwrap();
    assert_eq!(scratch_refusal,"snapshot_limit");
    let same=SqliteStore::inspect_legacy_stopped(&path,&broker,&independent,inventory_bytes).unwrap();
    assert_eq!(raw_digest(&canonical(&same.report["history"]).unwrap()),full_history_sha);
    same.check().unwrap();
    assert_eq!(climax_ipc::production::load(&state.join("broker-floor.json")).unwrap(),floor);
    let uid=rustix::process::getuid().as_raw();let gid=rustix::process::getgid().as_raw();
    save(&state.join("legacy-modes-maintained.json"),&json!({"measurement":observed,"floor":floor,
        "state_hex":climax_contracts::canonical::hex(&codec::encode(&before).unwrap()),"reader_excluded":true,"maintenance":report,"full_history_sha256":full_history_sha,
        "measured_pressure":{"inventory_bytes":inventory_bytes,"inspection_limit_bytes":limit,
            "inspection_refusal":refusal,"scratch_inventory_refusal":scratch_refusal},
        "held_reader_pressure":true,
        "pending_attempt_input":"corpus permit and consumption; actual Durable/helper grant; no workload"}),uid,gid,0o600);
}

#[test]
#[ignore="requires reviewed bounded private-root runner; not native04 replay"]
fn root_actual_legacy_modes_requalification() {
    let context=root_broker_capacity_config(true,false,true);
    let root=PathBuf::from(context["root"].as_str().unwrap());let state=PathBuf::from(context["state"].as_str().unwrap());
    let policy=PathBuf::from(context["policy_path"].as_str().unwrap());let sha=context["policy_sha256"].as_str().unwrap();
    let uid=context["uid"].as_u64().unwrap() as u32;let gid=context["gid"].as_u64().unwrap() as u32;
    child(&root,uid,gid,"legacy-modes-prepare");
    let maintained:Value=serde_json::from_slice(&fs::read(state.join("legacy-modes-maintained.json")).unwrap()).unwrap();
    let installer=File::open("/mnt/capacity/deployment/lifecycle/writer.lock").unwrap();installer.try_lock().unwrap();
    let mut inspector=Inspector::start(&root,uid,gid);let report=inspector.check();
    assert_eq!(report["floor"],maintained["floor"]);assert_eq!(report["inspection"]["wal_bytes"],0);
    assert_eq!(report["history_sha256"],maintained["full_history_sha256"],"genuine new history and seeded prefix remain authoritative");
    let original=&context["seed"]["original"];let mut book=Book::open(&policy,sha).unwrap();
    let admission=book.lookup(original).unwrap();let runtime=RuntimePolicy::open_fixed().unwrap();
    let mut transitions=vec![];
    for mode in ["legacy_degraded","legacy_recovery_only","legacy_operator_action_required"] {
        let usage=book.native_usage().unwrap().snapshot(&book).unwrap();
        let selected=if mode=="legacy_recovery_only" {
            let limit=context["legacy_image_bytes"].as_u64().unwrap();
            let mut next=usage["broker"].clone();
            next["head_bytes"]=json!(limit+1);
            let error=book.native_usage().unwrap().check_legacy_write(&book,"grant",&usage["broker"],&next).unwrap_err();
            assert_eq!(error,"legacy_recovery_only");
            let state=book.native_usage().unwrap().legacy_status(&book).unwrap();
            assert_eq!(state["reason"],"measured_window_unavailable");
            state
        } else {
            book.native_usage().unwrap().restrict_legacy(&book,mode,"explicit_fixture_restriction",
                &json!({"source":"same-original-mode-policy","pressure_proof":"separate-native04"})).unwrap()
        };
        let result=book.native_usage().unwrap().check_legacy_write(&book,"grant",&usage["broker"],&usage["broker"]);
        assert!(result.is_err());assert_eq!(book.lookup(original).unwrap(),admission);
        assert!(book.native_usage().unwrap().restrict_legacy(&book,"legacy_controlled","unqualified_restart",&Value::Null).is_err());
        drop(book);book=Book::open(&policy,sha).unwrap();
        assert_eq!(book.native_usage().unwrap().legacy_status(&book).unwrap(),selected);
        inspector.check();transitions.push(selected);
    }
    let mut previous:Option<LegacyRequalification>=None;
    for (number,mode) in ["legacy_recovery_only","legacy_degraded","legacy_controlled"].into_iter().enumerate() {
        let current=book.native_usage().unwrap().legacy_status(&book).unwrap();
        let snapshot=book.legacy_requalification_snapshot(&runtime,mode).unwrap();let genuine=inspector.check();
        assert_eq!(snapshot["usage"]["broker"]["floor_sha256"],genuine["floor_sha256"]);
        let tx=format!("legacy-modes-requalification-{number}");
        let proof=json!({"transaction_id":tx,"book":snapshot["book"],"runtime":snapshot["runtime"],
            "floor_sha256":genuine["floor_sha256"],"usage_sha256":raw_digest(&canonical(&snapshot["usage"]).unwrap()),
            "originals_sha256":snapshot["originals_sha256"],"bounds_sha256":snapshot["bounds_sha256"],
            "history_sha256":genuine["history_sha256"],"measurement_sha256":book.qualified_legacy().unwrap()["measurement_sha256"],
            "checkpoint_verified":true});
        let certificate=json!({"schema":"climax.legacy-requalification/1","transaction_id":tx,
            "expected_state_sha256":raw_digest(&canonical(&current).unwrap()),"expected_generation":current["generation"],
            "mode":mode,"snapshot_sha256":raw_digest(&canonical(&snapshot).unwrap()),"native_proof":proof});
        let path=Path::new("/mnt/capacity").join(format!("legacy-modes-certificate-{number}.json"));
        let digest=save(&path,&certificate,0,0,0o444);let held=LegacyRequalification::open(&path,&digest).unwrap();
        let mut callbacks=0;
        let selected=book.native_usage().unwrap().requalify_legacy(&book,&runtime,&held,|actual| {
            assert_eq!(actual,&snapshot);assert_eq!(inspector.check(),genuine);callbacks+=1;Ok(proof.clone())
        }).unwrap();assert_eq!(callbacks,3);assert_eq!(selected["mode"],mode);
        let mut retry_callbacks=0;
        let retry=book.native_usage().unwrap().requalify_legacy(&book,&runtime,&held,|actual| {
            assert_eq!(actual,&snapshot);assert_eq!(inspector.check(),genuine);retry_callbacks+=1;Ok(proof.clone())
        }).unwrap();assert_eq!(retry,selected);assert_eq!(retry_callbacks,2);
        if let Some(old)=previous.as_ref() {
            assert!(book.native_usage().unwrap().requalify_legacy(&book,&runtime,old,|_|panic!("stale certificate reached native callback")).is_err());
            assert_eq!(book.native_usage().unwrap().legacy_status(&book).unwrap(),selected);
        }
        previous=Some(held);
        assert_eq!(book.lookup(original).unwrap(),admission);transitions.push(selected.clone());
        drop(book);book=Book::open(&policy,sha).unwrap();assert_eq!(book.native_usage().unwrap().legacy_status(&book).unwrap(),selected);
    }
    assert!(book.pending_native_transfers("broker").unwrap().is_empty());drop(book);inspector.finish();drop(installer);
    child(&root,uid,gid,"legacy-modes-authority");
    println!("ROOT_LEGACY_MODES {}",json!({"transitions":transitions,"same_original":original,
        "history_sha256":report["history_sha256"],"floor":report["floor"],"measured":maintained["measurement"],
        "reader_exclusion":true,"held_reader_pressure":maintained["held_reader_pressure"],
        "measured_pressure":maintained["measured_pressure"],"physical_grant_pressure_proof":"separate-native04",
        "authority_adapter":"fixture inputs through actual Broker checks","production_authority_service":false,
        "pending_attempt":true,"broker_permit_issuance":false,"executed_workload":false,
        "initial_history_replay":true,"callbacks":"held-inventory-and-floor-recheck","terminal_settlement":"separate fixture receipt; corpus input through Durable and the capacity helper"}));
}

use crate::{broker::Broker,store::DomainStore,plan::{HostAuthority,ResolvedPlan,Resolution,CurrentFacts,CheckStage,Control,RecoveryProof}};
struct Authority {plan:Value,expired:bool}
impl HostAuthority for Authority {
 fn authenticate_retry(&self,r:&Record,raw:&[u8])->Result<()> {
  let q:Value=serde_json::from_slice(raw).map_err(|_|"fixture_request")?;
  if q["retry"]!=*r.value(){return Err("fixture_retry".into());}Ok(())
 }
 fn resolve(&self,_:&Record)->Result<Resolution> {
  Ok(Resolution{operation_id:"legacy-new-denied".into(),identity:self.plan["identity"].clone(),authority:self.plan["authority"].clone(),
   components:self.plan["components"].clone(),material_inputs:self.plan["material_inputs"].clone(),locks:json!([]),
   executable_digests:self.plan["invocation"]["commands"].as_array().unwrap().iter().map(|x|x["executable_digest"].as_str().unwrap().to_owned()).collect(),now_ms:self.plan["created_ms"].as_i64().unwrap()})
 }
 fn current(&self,_:&ResolvedPlan,locks:&Value,_:CheckStage)->Result<CurrentFacts> {
  let mut authority=self.plan["authority"].clone();
  // A changed authenticated grant epoch is revocation of the resolved grant,
  // not an invented legacy journal flag or a skipped authority check.
  if !self.expired {authority["grant"]["policy_epoch"]=json!("9");}
  Ok(CurrentFacts{identity:self.plan["identity"].clone(),authority,components:self.plan["components"].clone(),
   material_inputs:self.plan["material_inputs"].clone(),locks:locks.clone(),
   now_ms:if self.expired {self.plan["authority"]["grant"]["expires_ms"].as_i64().unwrap()+1}else{self.plan["created_ms"].as_i64().unwrap()},
   trusted_time:true,ready:true,approval_plan_digest:None,delegation:None,max_permit_lifetime_ms:3000})
 }
 fn authorize_control(&self,_:&ResolvedPlan,_:Control)->Result<()>{Err("unused".into())}
 fn verify_evidence(&self,_:&ResolvedPlan,_:&Record)->Result<()>{Err("unused".into())}
 fn compare_legacy(&self,_:&Record,_:&[u8])->Result<bool>{Err("unused".into())}
 fn verify_absence(&self,_:&ResolvedPlan,_:&RecoveryProof)->Result<()>{Err("unused".into())}
 fn authorize_retry_actor(&self,_:&ResolvedPlan,_:&str)->Result<()>{Err("unused".into())}
}
fn denied_authority<S:DomainStore>(broker:&mut Broker<S>)->Value {
 let f=fixtures();let mut outcomes=vec![];
 for expired in [true,false] {
  let mut q=f["public-request"].clone();q["retry"]["key"]=json!(if expired{"legacy-expired-new"}else{"legacy-revoked-new"});
  let retry=Record::from_value(q["retry"].clone(),"retry_identity").unwrap();let raw=canonical(&q).unwrap();
  let host=Authority{plan:f["plan"].clone(),expired};let before=broker.store().snapshot().unwrap();
  let error=broker.admit(before.revision(),&retry,&raw,&host).unwrap_err();assert_eq!(error,"authority_denied");
  assert_eq!(broker.store().snapshot().unwrap(),before);
  outcomes.push(json!({"expired":expired,"error":error,"revision":before.revision()}));
 }
 json!(outcomes)
}
pub(super) fn authority(state:&Path,identity:Record) {
 let owner=Durable::open_capacity_checked(state,&identity,false,||Ok(())).unwrap();
 let floor=climax_ipc::production::load(&state.join("broker-floor.json")).unwrap();
 let original=capacity::original(&owner.snapshot().unwrap().operations()["operation-a"]);
 let admission=Client::lookup("broker","operation",original.clone()).unwrap();
 let history=owner.storage_observation().unwrap()["history_rows"].as_u64().unwrap();let mut broker=Broker::new(owner);
 let outcomes=denied_authority(&mut broker);assert_eq!(broker.store().storage_observation().unwrap()["history_rows"],history);
 assert_eq!(climax_ipc::production::load(&state.join("broker-floor.json")).unwrap(),floor);
 assert_eq!(Client::lookup("broker","operation",original.clone()).unwrap(),admission);
 println!("LEGACY_ACTUAL_AUTHORITY_REFUSAL {}",outcomes);

 let before=broker.store().snapshot().unwrap();
 let mut expected=before.clone();
 checkpoint::tests::settle_measured_original(&mut expected).unwrap();
 expected.revision+=1;
 broker.store_mut().transaction(before.revision(),checkpoint::tests::settle_measured_original).unwrap();
 assert_eq!(broker.store().snapshot().unwrap(),expected);
 assert!(expected.operations()["operation-a"].terminal());
 assert_eq!(capacity::original(&expected.operations()["operation-a"]),original);
 let terminal_floor=climax_ipc::production::load(&state.join("broker-floor.json")).unwrap();
 assert_eq!(terminal_floor["revision"],expected.revision());
 let settled=Client::lookup("broker","operation",original.clone()).unwrap();
 for field in ["key","original","policy_sha256","profile","allocation_binding"] {
     assert_eq!(settled[field],admission[field]);
 }
 assert!(settled["transfer"].is_null());
 broker.store_mut().maintain_legacy(||Ok(())).unwrap();
 drop(broker);
 let owner=Durable::open_capacity_checked(state,&identity,false,||Ok(())).unwrap();
 assert_eq!(owner.snapshot().unwrap(),expected);
 assert_eq!(Client::lookup("broker","operation",original.clone()).unwrap(),settled);
 assert_eq!(climax_ipc::production::load(&state.join("broker-floor.json")).unwrap(),terminal_floor);
 let rows=owner.storage_observation().unwrap()["history_rows"].as_u64().unwrap();
 assert_eq!(rows,history+1);
 println!("LEGACY_ACTUAL_SAME_ORIGINAL_SETTLEMENT {}",json!({"original":original,"floor":terminal_floor,
     "history_rows":rows,"fixture_receipt":true,"workload_executed":false,"reopened":true}));
}
#[test]
fn legacy_mode_authority_fixture_reaches_real_expiry_and_changed_grant_checks() {
 let identity=Record::from_value(fixtures()["plan"]["components"]["broker"].clone(),"component").unwrap();
 let store=MemoryStore::new(identity,vec![],true).unwrap();let mut broker=Broker::new(store);
 assert_eq!(denied_authority(&mut broker).as_array().unwrap().len(),2);
}

#[test]
fn legacy_preexisting_reader_refuses_production_owner_then_same_history_reopens() {
    assert!(!rustix::process::geteuid().is_root());
    let base=PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("explicit disposable test root"));
    climax_ipc::private_root(&base).unwrap();
    let nonce=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let root=base.join(format!("legacy-reader-{}-{nonce}",std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    struct Cleanup(PathBuf);impl Drop for Cleanup {fn drop(&mut self){fs::remove_dir_all(&self.0).unwrap();}}
    let cleanup=Cleanup(root.clone());
    let broker=Record::from_value(fixtures()["plan"]["components"]["broker"].clone(),"component").unwrap();
    legacy_seed(&root,broker.clone());
    let seed:Value=serde_json::from_slice(&fs::read(root.join("legacy-seed.json")).unwrap()).unwrap();
    assert_held_reader_blocks_owner(&root,&broker);
    let floor=climax_ipc::production::load(&root.join("broker-floor.json")).unwrap();
    let database=root.join("broker/broker.sqlite3");let original=id(&database);
    let owner=Durable::open(&root,&broker,false).unwrap();
    assert_eq!(climax_contracts::canonical::hex(&codec::encode(&owner.snapshot().unwrap()).unwrap()),seed["history_prefix"][1]);
    assert_eq!(owner.storage_observation().unwrap()["history_rows"],2);assert_eq!(id(&database),original);
    assert_eq!(climax_ipc::production::load(&root.join("broker-floor.json")).unwrap(),floor);drop(owner);
    let inspected=SqliteStore::inspect_legacy_stopped(&root.join("broker"),&broker,&crate::production::minimum(&floor).unwrap(),139*1048576+64).unwrap();
    assert_eq!(raw_digest(&canonical(&inspected.report["history"]).unwrap()),seed["history_sha256"]);inspected.check().unwrap();drop(inspected);
    println!("LEGACY_PREEXISTING_READER production_open_refused=unready reader_transaction=true writer_callback_reached=true unchanged_floor=true same_full_history=true locking_downgrade=false capacity_helper_exercised=false");
    drop(cleanup);assert!(!root.exists());
}

fn assert_held_reader_blocks_owner(root:&Path,broker:&Record) {
    let floor=climax_ipc::production::load(&root.join("broker-floor.json")).unwrap();
    let database=root.join("broker/broker.sqlite3");let original=id(&database);
    let before=raw_digest(&fs::read(&database).unwrap());
    let reader=Connection::open_with_flags(&database,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW).unwrap();
    reader.busy_timeout(Duration::from_millis(20)).unwrap();reader.execute_batch("BEGIN;").unwrap();
    let rows:i64=reader.query_row("SELECT count(*) FROM history",[],|r|r.get(0)).unwrap();assert_eq!(rows,2);
    assert!(!reader.is_autocommit());
    let reached=std::cell::Cell::new(false);let started=std::time::Instant::now();
    let opened=Durable::open_checked(root,broker,false,||{reached.set(true);Ok(())});
    assert!(matches!(opened,Err(ref error) if error == "unready"));assert!(reached.get());
    assert!(started.elapsed()<Duration::from_secs(5));
    assert_eq!(raw_digest(&fs::read(&database).unwrap()),before);assert_eq!(id(&database),original);
    assert_eq!(climax_ipc::production::load(&root.join("broker-floor.json")).unwrap(),floor);
    assert_eq!(reader.query_row("SELECT count(*) FROM history",[],|r|r.get::<_,i64>(0)).unwrap(),2);
    reader.execute_batch("ROLLBACK;").unwrap();assert!(reader.is_autocommit());
}
